# alpicool: the frames of an Alpicool compressor fridge (pure, no Bluetooth).
#
# Ported from the MIT-licensed Home Assistant integration Gruni22/alpicool_ha_ble
# (custom_components/alpicool_ble/api.py and tools/alpicool_protocol.py), see
# README.md. A frame is
#   FE FE <len> <cmd> <data ...> <sum_hi> <sum_lo>
# where <len> counts the command, the data and the two sum bytes, and the sum
# is the 16-bit sum of every byte before it (header included), big-endian.
# Every temperature is a signed byte in the fridge's own unit (C or F).

class alp_decode
    static SVC = "1234"
    static WRITE = "1235"                   # commands
    static NOTIFY = "1236"                  # answers

    static BIND = 0x00
    static QUERY = 0x01
    static SET = 0x02
    static RESET = 0x04
    static SET_LEFT = 0x05
    static SET_RIGHT = 0x06

    static STATUS_1 = 18                    # status bytes of a single zone fridge
    static STATUS_2 = 28                    # of a dual zone fridge
    static MAX_LEN = 64                     # a larger length byte is not a frame
    static CHUNK = 20                       # bytes per write (default ATT MTU)

    static SAVERS = ["low", "mid", "high"]

    static def s8(v) return v > 127 ? v - 256 : v end

    static def sum16(b)
        var s = 0
        for i: 0 .. size(b) - 1 s += b[i] end
        return s & 0xFFFF
    end

    # cmd and data (bytes or nil) -> the whole frame
    static def frame(cmd, data)
        var n = data != nil ? size(data) : 0
        var f = bytes("FEFE")
        f.add(n + 3, 1)
        f.add(cmd & 0xFF, 1)
        if n > 0 f += data end
        var s = alp_decode.sum16(f)
        f.add(s >> 8, 1)
        f.add(s & 0xFF, 1)
        return f
    end

    static def bind() return alp_decode.frame(alp_decode.BIND, nil) end
    static def query() return alp_decode.frame(alp_decode.QUERY, nil) end

    # zone "left"/"right", temperature in the fridge's unit (-128..127)
    static def set_target(zone, t)
        var d = bytes()
        d.add(t & 0xFF, 1)
        return alp_decode.frame(zone == "right" ? alp_decode.SET_RIGHT
                                                : alp_decode.SET_LEFT, d)
    end

    # the SET command: every setting, copied from the last status payload `p`
    # with the changes in `ch` (keys locked, on, eco, saver; nil = unchanged).
    # 14 data bytes, 25 for a fridge with a second zone (as the app sends).
    static def set_all(p, ch)
        if !isinstance(p, bytes) || size(p) < alp_decode.STATUS_1 return nil end
        var d = p[0 .. 13]
        if ch.find("locked") != nil d[0] = ch["locked"] ? 1 : 0 end
        if ch.find("on") != nil d[1] = ch["on"] ? 1 : 0 end
        if ch.find("eco") != nil d[2] = ch["eco"] ? 1 : 0 end
        if ch.find("saver") != nil d[3] = ch["saver"] end
        if alp_decode.has_right(p)
            d.add(p[18], 1)
            d.add(0, 2)
            d += p[21 .. 25]
            d.add(0, 3)
        end
        return alp_decode.frame(alp_decode.SET, d)
    end

    static def has_right(p)
        return size(p) >= alp_decode.STATUS_2 && p[26] != 0x80
    end

    # the bytes of `f` split into chunks of `n` bytes -> list of bytes
    static def chunks(f, n)
        var out = []
        var i = 0
        while i < size(f)
            var e = i + n - 1
            if e > size(f) - 1 e = size(f) - 1 end
            out.push(f[i .. e])
            i += n
        end
        return out
    end

    # a status payload (the bytes after the command, without the sum) -> map,
    # or nil when it is too short
    static def status(p)
        if !isinstance(p, bytes) || size(p) < alp_decode.STATUS_1 return nil end
        var s8 = alp_decode.s8
        var st = {
            "locked": p[0] != 0,
            "on": p[1] != 0,
            "eco": p[2] == 1,               # run mode: 0 max, 1 eco
            "saver": p[3],                  # battery protection 0 low, 1 mid, 2 high
            "left_target": s8(p[4]),
            "temp_max": s8(p[5]),
            "temp_min": s8(p[6]),
            "left_hyst": s8(p[7]),
            "start_delay": p[8],            # minutes
            "unit": p[9],                   # 0 C, 1 F
            "left_temp": s8(p[14]),
            "bat_pct": p[15] != 0x7F ? p[15] : nil,
            "bat_v": (p[16] * 10 + p[17]) / 10.0,   # whole volts and tenths
            "dual": false,
            "raw": p.copy(),
        }
        if size(p) >= alp_decode.STATUS_2
            st["run_status"] = p[27]        # meaning not documented
        end
        if alp_decode.has_right(p)
            st["dual"] = true
            st["right_target"] = s8(p[18])
            st["right_hyst"] = s8(p[21])
            st["right_temp"] = s8(p[26])
        end
        return st
    end

    # the selectable target range [min, max]; the fridge's own when usable
    static def range(st)
        var lo = st["temp_min"]
        var hi = st["temp_max"]
        if lo < hi return [lo, hi] end
        return st["unit"] == 1 ? [-22, 68] : [-30, 20]
    end

    # does a frame carry a full status? QUERY and RESET answers do; a SET is
    # answered with a status, or echoed (14 or 25 data bytes: not a status)
    static def is_status(cmd, n)
        if cmd == alp_decode.QUERY || cmd == alp_decode.RESET
            return n >= alp_decode.STATUS_1
        end
        if cmd == alp_decode.SET
            return n == alp_decode.STATUS_1 || n >= alp_decode.STATUS_2
        end
        return false
    end
end

# The reassembly of notifications into frames. A notification may hold part
# of a frame (20 bytes at the default MTU) or more than one frame (a SET echo
# and the new status). feed(data) -> list of frames, each
# {cmd, payload (no sum), sum: "ok" / "doubled" / "bad", raw}. A sum that is
# neither the plain nor the doubled sum is accepted and marked: one fridge
# model is reported to send other bytes there. `junk` counts bytes skipped.
class alp_reader
    var buf
    var junk

    def init() self.buf = bytes() self.junk = 0 end
    def reset() self.buf = bytes() end

    def head()
        var b = self.buf
        for i: 0 .. size(b) - 2
            if b[i] == 0xFE && b[i + 1] == 0xFE return i end
        end
        return -1
    end

    def drop(n)
        if n <= 0 return end
        if n >= size(self.buf) self.buf = bytes() return end
        self.buf = self.buf[n ..]
    end

    def feed(data)
        self.buf += data
        var out = []
        while true
            var b = self.buf
            var s = size(b) >= 2 ? self.head() : -1
            if s < 0
                var keep = (size(b) > 0 && b[size(b) - 1] == 0xFE) ? 1 : 0
                self.junk += size(b) - keep
                self.drop(size(b) - keep)
                break
            end
            if s > 0 self.junk += s self.drop(s) b = self.buf end
            if size(b) < 3 break end
            var n = b[2]
            if n < 3 || n > alp_decode.MAX_LEN     # not a frame: resync
                self.junk += 1
                self.drop(1)
                continue
            end
            if size(b) < 3 + n break end
            var raw = b[0 .. n + 2]
            self.drop(n + 3)
            var got = raw.get(n + 1, -2)
            var want = alp_decode.sum16(raw[0 .. n])
            var sum = got == want ? "ok" : (got == (want * 2) & 0xFFFF ? "doubled" : "bad")
            var pay = n > 3 ? raw[4 .. n] : bytes()
            out.push({"cmd": raw[3], "payload": pay, "sum": sum, "raw": raw})
        end
        if size(self.buf) > 4 * (3 + alp_decode.MAX_LEN)
            self.junk += size(self.buf)
            self.buf = bytes()
        end
        return out
    end
end

return [alp_decode, alp_reader]
