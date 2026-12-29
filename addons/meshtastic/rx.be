# ml_rx: the session's receive queue (main.be's ml_session is `m`). The port's
# deliveries are queued in the order it tells them (a loss, the quiet gap before
# the data, the data) and decoded a few frames a call, the rest from a timer:
# each frame costs a few ms on the device (allocations), and a 1 KB delivery can
# hold 45 of them. The order is kept, so a gap is handled after every byte that
# came before it, as the sync guard needs (stream.be). A loss, a close, a new
# port or an internal fault (main.be) clears the queue.

class ml_rx
    # received data is queued and decoded a few frames a call, the rest from
    # a timer: each frame costs a few ms on the device (allocations), and a
    # 1 KB delivery can hold 45 of them
    static FRAMES_PER_CALL = 6
    static CALL_BUDGET_MS = 40         # and no more than this, past 1 frame
    static DRAIN_MS = 100              # the next part, from a timer
    static INQ_MAX = 4096              # bytes queued; past it, as a USB drop

    # ml_stream.feed(), but each frame is handled as it comes out: a bad one
    # breaks alignment for the bytes right after it, as in the C. From data[i];
    # stops after `budget` frames, or CALL_BUDGET_MS. Returns [next i, frames]
    static def on_bytes(m, data, i, budget, t0)
        var s = m.s
        var len = size(data)
        var frames = 0
        while i < len && frames < budget && m.port != nil &&
              (frames == 0 || millis() - t0 < ml_rx.CALL_BUDGET_MS)
            var r = s.r
            if s.synced && r.state == 4         # inside a frame body: take a run
                var take = r.want - r.got
                if take > len - i take = len - i end
                r.body += data[i .. i + take - 1]
                r.got += take
                i += take
                if r.got >= r.want
                    r.state = 0
                    frames += 1
                    m.on_frame(r.body, s.epoch)
                    ml_session.tidy()           # 1 KB of frames is a lot of garbage
                end
            else
                var f = ml_stream.byte(s, data[i])
                i += 1
                if f != nil
                    frames += 1
                    m.on_frame(f, s.epoch)
                    ml_session.tidy()
                end
            end
        end
        return [i, frames]
    end

    # a quiet line is a frame boundary: (re)sync there, only there
    static def on_gap(m)
        if m.gap_done return end
        m.release_held()
        ml_stream.gap(m.s)
        m.gap_done = true
        if m.want_at_gap && m.st == "handshake"     # the line is quiet: ask now
            m.want_at_gap = false
            m.write(ml_proto.frame_want_config(ml_proto.ML_WANT_NO_NODES))
        end
    end

    # in the order the port told them: a loss, the quiet gap before the data, the data
    static def on_data(m, data, info)
        if info["dropped"] > 0 m.inq.push(["lost"]) end
        if info["gap"] m.inq.push(["gap"]) end
        var n = size(data)
        if n > 0
            if m.inq_bytes + n > ml_rx.INQ_MAX
                m.inq.push(["lost"])        # no room: as if the port dropped it
            else
                m.inq.push(["data", data, 0])
                m.inq_bytes += n
            end
        end
        ml_rx.drain(m)
    end

    # the queue, a few frames a call; the rest from a timer
    static def drain(m)
        ml_session.tidy()
        var t0 = millis()
        var budget = ml_rx.FRAMES_PER_CALL
        while size(m.inq) > 0 && budget > 0
            var it = m.inq[0]
            if it[0] == "lost"
                ml_stream.lost(m.s)
                m.gap_done = false                 # bytes went by: the next gap counts
                m.inq.remove(0)
            elif it[0] == "gap"
                budget -= size(m.pending)          # held DMs run here: as frames
                ml_rx.on_gap(m)
                m.inq.remove(0)
            else
                if it[2] == 0 m.gap_done = false end
                var r = ml_rx.on_bytes(m, it[1], it[2], budget, t0)
                if size(m.inq) == 0 || m.inq[0] != it
                    break                          # a fault or a close cleared it
                end
                budget -= r[1]
                m.inq_bytes -= r[0] - it[2]
                it[2] = r[0]
                if r[0] >= size(it[1])
                    m.inq.remove(0)
                end
            end
            if millis() - t0 >= ml_rx.CALL_BUDGET_MS break end
        end
        if size(m.inq) > 0 && !m.draining
            m.draining = true
            after(ml_rx.DRAIN_MS, def ()
                m.draining = false
                try ml_rx.drain(m) except .. as e m.fault("drain", e) end
            end)
        end
    end
end

return ml_rx
