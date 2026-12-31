# ecoflow: the EcoFlow Bluetooth protocol, ported from ha-ef-ble (Apache-2.0,
# see NOTICE): the checksums, the outer frame (5A 5A), the inner packet (AA),
# and the fields of the Delta 3 Plus report (pd335_sys DisplayPropertyUpload).
# No state of the session here: main.be holds the keys.
#
# load("proto.be") gives [ef_proto, ef_reader].
import string

class ef_proto
    static T8 = nil                     # CRC-8, poly 0x07, init 0 (crc.py)
    static T16 = nil                    # CRC-16/ARC, poly 0x8005 reflected, init 0

    static def crc8(b, n)
        var t = ef_proto.T8
        var c = 0
        for i: 0 .. n - 1 c = t[c ^ b[i]] end
        return c
    end

    static def crc16(b, off, n)
        var t = ef_proto.T16
        var c = 0
        for i: off .. off + n - 1 c = t[(c ^ b[i]) & 0xFF] ^ (c >> 8) end
        return c
    end

    # The outer frame (encpacket.py): 5A 5A, the frame type in the high nibble
    # (0: a handshake step, plain; 1: a packet, encrypted), 01, the length of
    # what follows (payload and CRC), the payload, CRC-16 of all before it.
    static def frame(ft, pl)
        var f = bytes("5A5A")
        f.add(ft << 4, 1)
        f.add(1, 1)
        f.add(size(pl) + 2, 2)
        f += pl
        f.add(ef_proto.crc16(f, 0, size(f)), 2)
        return f
    end

    # The inner packet (packet.py; V3 and the 0x13 kind): AA, version, payload
    # length, CRC-8 of those 4 bytes, 0D, seq (4 zero bytes), 00 00, src, dst,
    # 01 01, cmd set, cmd id, payload, CRC-16 of all before it.
    static def packet(src, dst, cs, ci, pl, ver)
        var p = bytes("AA")
        p.add(ver, 1)
        p.add(size(pl), 2)
        p.add(ef_proto.crc8(p, 4), 1)
        p += bytes("0D000000000000")
        p.add(src, 1)
        p.add(dst, 1)
        if (ver & 0x0F) >= 3 p.add(1, 1) p.add(1, 1) end
        p.add(cs, 1)
        p.add(ci, 1)
        p += pl
        p.add(ef_proto.crc16(p, 0, size(p)), 2)
        return p
    end

    # A decrypted packet: {src, dst, set, id, pl, ver}, or a text saying why
    # not. The payload of the 0x13 kind is XORed with seq[0] (the Delta 3
    # reads it so, xor_payload) and may end in BB BB instead of a CRC.
    static def parse(d)
        var n = size(d)
        if n < 5 || d[0] != 0xAA return "not a packet (no AA)" end
        var vb = d[1]
        var v = vb & 0x0F
        var sent = (vb & 0x10) != 0
        if vb == 4 return "a V4 packet (not supported)" end
        if v != 2 && v != 3 return string.format("version %02X is not known", vb) end
        if n < (v == 2 ? 18 : 20) return "too short" end
        if ef_proto.crc8(d, 4) != d[4] return "header CRC-8 wrong" end
        var len = d.get(2, 2)
        var at = v == 2 ? 16 : 18
        if at + len > n return "shorter than its length" end
        if !sent && !(d[n - 2] == 0xBB && d[n - 1] == 0xBB)
            if ef_proto.crc16(d, 0, n - 2) != d.get(n - 2, 2) return "CRC-16 wrong" end
        end
        var pl = len > 0 ? d[at .. at + len - 1] : bytes()
        var x = d[6]
        if x != 0
            for i: 0 .. size(pl) - 1 pl[i] = pl[i] ^ x end
        end
        if sent && size(pl) >= 2 && pl[-2] == 0xBB && pl[-1] == 0xBB pl = pl[0 .. -3] end
        return {"src": d[12], "dst": d[13], "set": d[at - 2], "id": d[at - 1], "pl": pl,
                "ver": vb}
    end

    # The report's fields read here (pd335_sys.proto, DisplayPropertyUpload)
    static FIELDS = {1: "err", 3: "in_w", 4: "out_w", 13: "usb", 33: "dc", 54: "ac_in_w",
                     70: "pv2_w", 259: "temp", 262: "soc", 268: "dsg_min", 269: "chg_min",
                     270: "max_chg", 271: "min_dsg", 361: "pv1_w", 363: "pv1_type",
                     367: "ac", 368: "ac_out_w", 422: "pv2_type"}

    # A report's protobuf: {name: value} of the FIELDS present (floats as
    # reals), or nil when the bytes are not a protobuf message. A report
    # carries only what changed, so the caller merges.
    static def report(b)
        var names = ef_proto.FIELDS
        var n = size(b)
        var o = 0
        var r = {}
        while o < n
            var t = wire.varint(b, o)
            if t == nil return nil end
            var f = t[0] >> 3
            var w = t[0] & 7
            var name = names.find(f)
            o = t[1]
            if f == 0 return nil end
            if w == 0
                var v = wire.varint(b, o)
                if v == nil return nil end
                o = v[1]
                if name != nil r[name] = v[0] end
            elif w == 5
                if o + 4 > n return nil end
                if name != nil r[name] = b.getfloat(o) end
                o += 4
            elif w == 1
                o += 8
            elif w == 2
                var l = wire.varint(b, o)
                if l == nil || l[0] < 0 return nil end
                o = l[1] + l[0]
            else
                return nil
            end
            if o > n return nil end
        end
        return r
    end

    # A ConfigWrite of one varint field (cfg_ac_out_open 76,
    # cfg_dc_12v_out_open 18, cfg_usb_open 19)
    static def config(field, v)
        var b = bytes()
        wire.put_tag(b, field, 0)
        wire.put_varint(b, v)
        return b
    end
end

ef_proto.T8 = bytes()
ef_proto.T16 = []
for i: 0 .. 255
    var c = i
    for k: 0 .. 7 c = (c & 0x80) != 0 ? ((c << 1) ^ 0x07) & 0xFF : (c << 1) & 0xFF end
    ef_proto.T8.add(c, 1)
    c = i
    for k: 0 .. 7 c = (c & 1) != 0 ? (c >> 1) ^ 0xA001 : c >> 1 end
    ef_proto.T16.push(c)
end

# Frames out of notifications (frame_assembler.py): a frame may come in
# pieces, and 5A 5A inside a payload is not a frame. A candidate that is not
# a frame is left by one byte, not two as the reference does, so a stray 5A
# just before a frame does not take the frame's first byte. feed() gives
# [[type, payload], ...]; junk counts the bytes skipped, bad the frames whose
# CRC was wrong.
class ef_reader
    var buf, junk, bad
    def init() self.buf = bytes() self.junk = 0 self.bad = 0 end
    def reset() self.buf = bytes() end
    static def find(d, from)
        var n = size(d) - 1
        var i = from
        while i < n
            if d[i] == 0x5A && d[i + 1] == 0x5A return i end
            i += 1
        end
        return -1
    end
    def feed(data)
        var d = self.buf + data
        var out = []
        while size(d) > 0
            var s = ef_reader.find(d, 0)
            if s < 0                        # keep a last 5A: it may start a frame
                var keep = d[-1] == 0x5A ? 1 : 0
                self.junk += size(d) - keep
                d = keep == 1 ? d[-1 ..] : bytes()
                break
            end
            if s > 0 self.junk += s  d = d[s ..] end
            if size(d) < 8 break end
            var len = d.get(4, 2)
            var e = 6 + len
            if len > 2048 || len < 2        # no frame of this station is that long
                self.junk += 1
                d = d[1 ..]
                continue
            end
            if e > size(d)
                var nx = ef_reader.find(d, 2)
                if nx < 0 break end         # the rest comes in the next notification
                self.junk += nx
                d = d[nx ..]
                continue
            end
            if ef_proto.crc16(d, 0, e - 2) != d.get(e - 2, 2)
                self.bad += 1
                self.junk += 1
                d = d[1 ..]
                continue
            end
            out.push([d[2] >> 4, d[6 .. e - 3]])
            d = d[e ..]
        end
        if size(d) > 4096 self.junk += size(d)  d = bytes() end
        self.buf = d
        return out
    end
end

return [ef_proto, ef_reader]
