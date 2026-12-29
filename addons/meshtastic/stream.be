# ml_stream: the Meshtastic stream framing and the sync guard (pure).
# Frame: 0x94 0xC3, a big-endian 16-bit length (512 at most), then the body.
# Bytes outside a frame are the node's text log. The sync guard never lets the
# reassembler hunt for a frame start inside live data (a packet payload can hold
# a forged frame): it (re)starts only at a quiet gap, and any byte outside a
# frame, bad length or dropped byte desyncs it until the next gap.
# Ported from mesh_link_pb.c / mesh_link_pb.h (volt-build meatpi-components
# 948d020), 2026-12-27.
#
# C names: ml_reasm_init/ml_reasm_byte -> ml_stream.reasm_init/reasm_byte (the
# file has one global); ml_stream_X(s, ...) -> ml_stream.X(s, ...). A frame
# that comes out is its body as bytes (the C returns the length and leaves the
# body in r->body); no frame is nil.

class ml_stream
    static ML_START1 = 0x94
    static ML_START2 = 0xC3
    static ML_FRAME_MAX = 512
    static ML_GAP_MS = 500

    # reassembler states (RS_* in the C)
    static RS_WAIT1 = 0
    static RS_WAIT2 = 1
    static RS_LEN1 = 2
    static RS_LEN2 = 3
    static RS_BODY = 4

    # ml_reasm_t
    static class reasm
        var state
        var want            # body length of the frame in progress
        var got
        var body            # bytes: the frame in progress, or the last one out
        var loose           # bytes outside frames (node log text)
        var bad_len         # a length over ML_FRAME_MAX: resynced

        def init()
            self.state = 0
            self.want = 0
            self.got = 0
            self.body = bytes()
            self.loose = 0
            self.bad_len = 0
        end
    end

    # ml_stream_t
    static class state
        var r
        var synced
        var epoch           # bumped on every loss of alignment
        var desyncs         # times alignment was lost
        var discarded       # bytes dropped while not synced

        def init()
            self.r = ml_stream.reasm()
            self.synced = false
            self.epoch = 0
            self.desyncs = 0
            self.discarded = 0
        end
    end

    static def reasm_init(r)
        r.init()
    end

    # One byte in. The frame body (bytes, valid for good: the next frame gets
    # a new buffer) when a frame just completed, else nil.
    static def reasm_byte(r, b)
        var st = r.state
        if st == 0                                  # RS_WAIT1
            if b == 0x94
                r.state = 1
            else
                r.loose += 1
            end
        elif st == 1                                # RS_WAIT2
            if b == 0xC3
                r.state = 2
            else
                r.loose += 1                        # the 0x94 was log text
                if b == 0x94
                    r.state = 1
                else
                    r.state = 0
                    r.loose += 1
                end
            end
        elif st == 2                                # RS_LEN1
            r.want = b << 8
            r.state = 3
        elif st == 3                                # RS_LEN2
            r.want = r.want | b
            r.got = 0
            if r.want > 512
                r.bad_len += 1
                r.state = 0                         # resync on the next 0x94
            elif r.want == 0
                r.state = 0                         # an empty frame: nothing
            else
                r.body = bytes()
                r.state = 4
            end
        else                                        # RS_BODY
            r.body.add(b, 1)
            r.got += 1
            if r.got >= r.want
                r.state = 0
                return r.body
            end
        end
        return nil
    end

    # ---- the sync guard

    # a quiet line (idle >= ML_GAP_MS): the next byte starts a frame
    static def gap(s)
        if s.synced && s.r.state != 0
            s.desyncs += 1                          # a frame stopped half-way
            s.epoch += 1
        end
        s.r.init()
        s.synced = true
    end

    # bytes were dropped
    static def lost(s)
        if s.synced
            s.desyncs += 1
        end
        s.epoch += 1
        s.synced = false
    end

    # true when a frame that came out in epoch_at_frame is still trusted: call
    # at a quiet gap, BEFORE gap()
    static def confirm(s, epoch_at_frame)
        return s.synced && s.r.state == 0 && s.epoch == epoch_at_frame
    end

    # Like reasm_byte(), but only while synced.
    static def byte(s, b)
        if !s.synced
            s.discarded += 1
            return nil
        end
        var loose = s.r.loose
        var bad = s.r.bad_len
        var f = ml_stream.reasm_byte(s.r, b)
        if s.r.loose != loose || s.r.bad_len != bad
            ml_stream.lost(s)                       # a byte between frames
            return nil
        end
        return f
    end

    # A chunk (bytes) through byte(). Returns the frames that came out, as
    # [body, epoch] pairs: the epoch is the stream's at that moment, which
    # confirm() wants later. Inside a frame body no byte can change anything but
    # the body, so a run of them is taken in one go.
    static def feed(s, data)
        var out = []
        var n = size(data)
        var i = 0
        while i < n
            var r = s.r
            if s.synced && r.state == 4
                var take = r.want - r.got
                if take > n - i
                    take = n - i
                end
                r.body += data[i .. i + take - 1]
                r.got += take
                i += take
                if r.got >= r.want
                    r.state = 0
                    out.push([r.body, s.epoch])
                end
            else
                var f = ml_stream.byte(s, data[i])
                i += 1
                if f != nil
                    out.push([f, s.epoch])
                end
            end
        end
        return out
    end
end

return ml_stream
