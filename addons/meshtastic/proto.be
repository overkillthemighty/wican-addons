# ml_proto: the few Meshtastic protobuf messages mesh_link uses (pure): FromRadio
# decode, ToRadio encode, a Routing payload's error, the UTF-8 cut for a text.
# Every field and FromRadio variant mesh_link does not use is skipped by its tag.
# Field numbers: meshtastic/protobufs mesh.proto, checked against the 2.8.1 node.
# Ported from mesh_link_pb.c / mesh_link_pb.h (volt-build meatpi-components
# 948d020), 2026-12-27.
#
# C names: ml_pb_decode -> ml_proto.decode, ml_pb_frame_X -> ml_proto.frame_X,
# ml_pb_routing_error -> ml_proto.routing_error, ml_utf8_cut -> ml_proto.utf8_cut.
# A decoded frame is {"kind", "value", "pkt"} (kind: "other", "packet", "my_info",
# "config_complete", "rebooted"); pkt always holds every ml_packet_t field.
# Encoders return the framed bytes, or nil where the C returns 0; an optional
# trailing cap stands in for the C's out-buffer size.

class ml_proto
    static ML_START1 = 0x94
    static ML_START2 = 0xC3
    static ML_FRAME_MAX = 512
    static ML_TEXT_MAX = 200
    static ML_PORT_TEXT = 1
    static ML_PORT_ROUTING = 5
    static ML_NODE_BCAST = 0xFFFFFFFF
    static ML_WANT_NO_NODES = 69420

    # wire types
    static WT_VARINT = 0
    static WT_I64 = 1
    static WT_LEN = 2
    static WT_I32 = 5

    # MeshPacket fields read as a plain uint32 (varint or fixed32)
    static PKT_U32 = {
        1: "from", 2: "to", 3: "channel", 6: "id", 7: "rx_time", 9: "hop_limit",
        15: "hop_start", 21: "transport"
    }

    # An empty ml_packet_t (the C's memset 0). pubkey is nil for "none" (the C's
    # pubkey_len 0); payload is an empty bytes for "none".
    static def packet()
        return {
            "from": 0, "to": 0, "id": 0, "channel": 0, "rx_time": 0, "hop_limit": 0,
            "hop_start": 0, "transport": 0, "want_ack": false, "pki": false,
            "pubkey": nil, "decoded": false, "portnum": 0, "payload": bytes(),
            "request_id": 0
        }
    end

    # rd_u32: a uint32 whatever its wire type. -1 when the wire type cannot be
    # one (the C then marks the whole message bad).
    static def u32(wt, v)
        if wt == 5
            return v
        elif wt == 0
            return v & 0xFFFFFFFF
        end
        return -1
    end

    # a LEN field's bytes as a copy
    static def slice(buf, e)
        if e[1] == 0
            return bytes()
        end
        return buf[e[0] .. e[0] + e[1] - 1]
    end

    # MeshPacket.decoded (Data). false = malformed.
    static def decode_data(buf, off, len, pkt)
        var fl = wire.fields(buf, off, len)
        if fl == nil
            return false
        end
        for e: fl
            var f = e[0]
            var wt = e[1]
            if f == 1 && wt == 0
                pkt["portnum"] = ml_proto.u32(wt, e[2])
            elif f == 2 && wt == 2
                pkt["payload"] = ml_proto.slice(buf, e[2])
            elif f == 6 && (wt == 5 || wt == 0)
                pkt["request_id"] = ml_proto.u32(wt, e[2])
            end
        end
        return true
    end

    # FromRadio.packet (MeshPacket). false = malformed.
    static def decode_packet(buf, off, len, pkt)
        var fl = wire.fields(buf, off, len)
        if fl == nil
            return false
        end
        var u32map = ml_proto.PKT_U32
        for e: fl
            var f = e[0]
            var wt = e[1]
            if u32map.contains(f)
                var v = ml_proto.u32(wt, e[2])
                if v < 0
                    return false
                end
                pkt[u32map[f]] = v
            elif f == 10 || f == 17
                var v = ml_proto.u32(wt, e[2])
                if v < 0
                    return false
                end
                pkt[f == 10 ? "want_ack" : "pki"] = (v != 0)
            elif f == 4
                if wt != 2
                    return false
                end
                pkt["decoded"] = true
                if !ml_proto.decode_data(buf, e[2][0], e[2][1], pkt)
                    return false
                end
            elif f == 16
                if wt != 2
                    return false
                end
                var n = e[2][1]
                if n > 32
                    n = 32
                end
                pkt["pubkey"] = n > 0 ? buf[e[2][0] .. e[2][0] + n - 1] : nil
            end
        end
        return true
    end

    # One frame body. Returns the map, or nil = malformed (truncated field, bad
    # wire type, or not bytes); an unknown field or variant is not an error.
    static def decode(buf)
        if !isinstance(buf, bytes)
            return nil
        end
        var fl = wire.fields(buf)
        if fl == nil
            return nil
        end
        var kind = "other"
        var num = 0
        var pkt = ml_proto.packet()
        for e: fl
            var f = e[0]
            var wt = e[1]
            if f == 2 && wt == 2
                pkt = ml_proto.packet()
                kind = "packet"
                if !ml_proto.decode_packet(buf, e[2][0], e[2][1], pkt)
                    return nil
                end
            elif f == 3 && wt == 2
                kind = "my_info"
                var sub = wire.fields(buf, e[2][0], e[2][1])
                if sub == nil
                    return nil
                end
                for s: sub
                    if s[0] == 1
                        var v = ml_proto.u32(s[1], s[2])
                        if v < 0
                            return nil
                        end
                        num = v
                    end
                end
            elif f == 7 && wt == 0
                kind = "config_complete"
                num = e[2] & 0xFFFFFFFF
            elif f == 8 && wt == 0
                if (e[2] & 0xFFFFFFFF) != 0
                    kind = "rebooted"
                end
            end
        end
        return {"kind": kind, "value": num, "pkt": pkt}
    end

    # ---- encode

    # the stream header and the body, or nil when it does not fit cap
    static def framed(body, cap)
        var n = size(body)
        if cap != nil && n + 4 > cap
            return nil
        end
        var out = bytes()
        out.add(0x94, 1)
        out.add(0xC3, 1)
        out.add(n >> 8, 1)
        out.add(n & 0xFF, 1)
        out += body
        return out
    end

    static def frame_want_config(config_id, cap)
        var body = bytes()
        wire.put_tag(body, 3, 0)                    # ToRadio.want_config_id
        wire.put_varint(body, config_id & 0xFFFFFFFF)
        return ml_proto.framed(body, cap)
    end

    static def frame_heartbeat(cap)
        var body = bytes()
        wire.put_tag(body, 7, 2)                    # ToRadio.heartbeat {}
        wire.put_varint(body, 0)
        return ml_proto.framed(body, cap)
    end

    # A text DM (or a broadcast with to = ML_NODE_BCAST). text is a string or
    # bytes. len (optional) is the C's length: the first len bytes are sent.
    static def frame_text(to, id, channel, want_ack, text, len, cap)
        var p = ml_proto.as_bytes(text)
        if p == nil
            return nil
        end
        if len != nil
            if len < 0 || len > size(p)
                return nil
            end
            p = len > 0 ? p[0 .. len - 1] : bytes()
        end
        return ml_proto.frame_data(to, id, channel, want_ack, 1, p, cap)
    end

    # The same for any port (binary payload, e.g. a report on port 256).
    static def frame_data(to, id, channel, want_ack, portnum, payload, cap)
        var tx = {"to": to, "id": id, "channel": channel, "want_ack": want_ack,
                  "portnum": portnum, "payload": payload}
        return ml_proto.frame_packet(tx, cap)
    end

    # One packet, all options. tx: to, id, channel, want_ack, hop_limit (0 = the
    # node's default, 1..7), portnum, payload (bytes or string, or nil = empty),
    # pki (MeshPacket.pki_encrypted), pubkey (nil or 32 bytes); a missing key is
    # 0, false or nil. nil = refused (too long, hop_limit over 7, no room).
    static def frame_packet(tx, cap)
        if !isinstance(tx, map)
            return nil
        end
        var payload = ml_proto.as_bytes(tx.find("payload"))
        var channel = tx.find("channel", 0) & 0xFF
        var hop_limit = tx.find("hop_limit", 0) & 0xFF
        var pubkey = tx.find("pubkey")
        if payload == nil || size(payload) > 200 || hop_limit > 7
            return nil
        end
        if pubkey != nil && !(isinstance(pubkey, bytes) && size(pubkey) == 32)
            return nil                              # the C reads 32 bytes
        end

        var data = bytes()                          # Data { portnum, payload }
        wire.put_tag(data, 1, 0)
        wire.put_varint(data, tx.find("portnum", 0) & 0xFFFFFFFF)
        wire.put_tag(data, 2, 2)
        wire.put_varint(data, size(payload))
        data += payload

        # MeshPacket { to, [channel], decoded, id, [hop_limit], [want_ack],
        # [public_key], [pki_encrypted] }
        var pkt = bytes()
        wire.put_tag(pkt, 2, 5)
        wire.put_fixed32(pkt, tx.find("to", 0) & 0xFFFFFFFF)
        if channel != 0
            wire.put_tag(pkt, 3, 0)
            wire.put_varint(pkt, channel)
        end
        wire.put_tag(pkt, 4, 2)
        wire.put_varint(pkt, size(data))
        pkt += data
        wire.put_tag(pkt, 6, 5)
        wire.put_fixed32(pkt, tx.find("id", 0) & 0xFFFFFFFF)
        if hop_limit != 0
            wire.put_tag(pkt, 9, 0)
            wire.put_varint(pkt, hop_limit)
        end
        if tx.find("want_ack", false)
            wire.put_tag(pkt, 10, 0)
            wire.put_varint(pkt, 1)
        end
        if pubkey != nil
            wire.put_tag(pkt, 16, 2)
            wire.put_varint(pkt, 32)
            pkt += pubkey
        end
        if tx.find("pki", false)
            wire.put_tag(pkt, 17, 0)
            wire.put_varint(pkt, 1)
        end

        var body = bytes()                          # ToRadio.packet
        wire.put_tag(body, 1, 2)
        wire.put_varint(body, size(pkt))
        body += pkt
        if size(body) > 512
            return nil
        end
        return ml_proto.framed(body, cap)
    end

    # nil -> empty bytes, string -> its UTF-8 bytes, bytes -> itself; else nil
    static def as_bytes(x)
        if x == nil
            return bytes()
        elif isinstance(x, bytes)
            return x
        elif type(x) == "string"
            return bytes().fromstring(x)
        end
        return nil
    end

    # A ROUTING_APP payload's error_reason (Routing field 3; absent = 0 = NONE,
    # an ACK). Returns [ok, err]; ok false = malformed (err is then 0: the C
    # leaves whatever it had read before the bad field).
    static def routing_error(payload)
        var p = payload == nil ? bytes() : payload
        var fl = wire.fields(p)
        if fl == nil
            return [false, 0]
        end
        var err = 0
        for e: fl
            if e[0] == 3 && e[1] == 0
                err = e[2] & 0xFFFFFFFF
            end
        end
        return [true, err]
    end

    # Length to cut s (a string or bytes; len bytes of it, default all) to:
    # <= ML_TEXT_MAX, never inside a UTF-8 sequence.
    static def utf8_cut(s, len)
        var b = ml_proto.as_bytes(s)
        var n = len == nil ? size(b) : len
        if n > size(b)
            n = size(b)                             # the C would read past s
        end
        if n <= 200
            return n
        end
        n = 200
        while n > 0 && (b[n] & 0xC0) == 0x80
            n -= 1
        end
        return n
    end
end

return ml_proto
