# ml_proto: the protobuf cases of mesh_link's host tests, case by case.
# Ported from host_test/main/test_pb.c (decode and encode cases) and the decoder
# part of test_fuzz.c, with test_vectors.h (real 2.8.1 frames, and the expected
# ToRadio bytes from the official protobuf serializer), volt-build
# meatpi-components 948d020, 2026-12-27. Added: every frame_packet option against
# an independent encoder, utf8_cut, routing_error, and the wire.fields limits.

var ml_proto = harness.source("proto.be")

# ---- test_vectors.h
var FR_MY_INFO = bytes(
    "1A2E08DF9CF5E10240BA970158F8EB016210A0A1A2A3A4A5A6A7A8A9AAABACADAEAF6A0968656C74" +
    "65632D763378C801")
var FR_CONFIG_COMPLETE = bytes("38AC9E04")
var FR_UNKNOWN_VARIANT = bytes(
    "9A01EF010A0C0A0A000103040506070809100A0D0A0B000103040506070A0B0C0D0A0F0A0B000103" +
    "040506070A0B0C0D100A0A0F0A0B000103040506070A0B0C0D100D0A080A020E0F100E18010A080A" +
    "020C0D100D180112020801120208021204080310011204081D100212040820100312020804120208" +
    "0512020806120208161202080912020807120208081202080A1202080B1202080C1202080E120208" +
    "1012020811120208121202081312020814120208151202081712020818120208191202081A120408" +
    "1B10041204081C100412040821100412040825100512040822100512040823100512040824100512" +
    "02080D")
var FR_HELLO_PKI = bytes(
    "12640D9C3C2B1A155F4E3D2C220B0801120548656C6C6F48013581DFB6503D2D161A6B4500003441" +
    "4807500160CDFFFFFFFFFFFFFFFF0178078201205E1F2A7C3B9D4E608172A3B4C5D6E7F80912A3B4" +
    "C5D6E7F8091A2B3C4D5E6F0A88010198019C01A80101")
var FR_HA_DM_PKI = bytes(
    "1288010D38504F3E155F4E3D2C22300801122A576943414E206D657368207465737420312066726F" +
    "6D2048412028636F64696E672073657373696F6E294801354E2593D73DAA111A6B45000028414807" +
    "500160BAFFFFFFFFFFFFFFFF017807820120404142434445464748494A4B4C4D4E4F505152535455" +
    "565758595A5B5C5D5E5F880101980138A80101")
var FR_ROUTING_ACK = bytes(
    "12360D38504F3E155F4E3D2C220D08051202180035F34EDCF04801359E709CBC3DB6111A6B450000" +
    "2C4160BAFFFFFFFFFFFFFFFF01A80101")
var FR_QUEUE_STATUS = bytes("5A0410101810")
var FR_BROADCAST = bytes("12220D7856341215FFFFFFFF220D0801120968656C6C6F20616C6C352A00000048037803")
var FR_REBOOTED = bytes("4001")
var TX_WANT_CONFIG = bytes("94C3000418AC9E04")
var TX_HEARTBEAT = bytes("94C300023A00")
var TX_TEXT_ACK = bytes("94C3001B0A19159C3C2B1A220B080112074C4F434B206F6B35040302015001")
var TX_TEXT_BCAST_CH2_200 = bytes(
    "94C300DF0ADC0115FFFFFFFF180222CD01080112C801787878787878787878787878787878787878" +
    "78787878787878787878787878787878787878787878787878787878787878787878787878787878" +
    "78787878787878787878787878787878787878787878787878787878787878787878787878787878" +
    "78787878787878787878787878787878787878787878787878787878787878787878787878787878" +
    "78787878787878787878787878787878787878787878787878787878787878787878787878787878" +
    "787878787878787878787878787878787878787878783507000000")
var FR_CARRIER = bytes(
    "127F0DDEC0AD0B15FFFFFFFF226E0801126A94C3006612640D9C3C2B1A155F4E3D2C220B08011205" +
    "48656C6C6F48013581DFB6503D2D161A6B45000034414807500160CDFFFFFFFFFFFFFFFF01780782" +
    "01205E1F2A7C3B9D4E608172A3B4C5D6E7F80912A3B4C5D6E7F8091A2B3C4D5E6F0A88010198019C" +
    "01A801013563000000")


# ---- helpers

def tail(b, from)
    return b[from .. size(b) - 1]
end

def head(b, n)
    return n > 0 ? b[0 .. n - 1] : bytes()
end

def rep(ch, n)
    var b = bytes()
    for i: 1 .. n
        b.add(ch, 1)
    end
    return b
end

def hex_of(b)
    return b == nil ? "nil" : b.tohex()
end

def eq_bytes(got, want, msg)
    harness.eq(hex_of(got), hex_of(want), msg)
end

var HELLO_KEY = bytes("5E1F2A7C3B9D4E608172A3B4C5D6E7F80912A3B4C5D6E7F8091A2B3C4D5E6F0A")

# ---- test_pb.c: decode

def test_decode_hello_pki_dm()
    var fr = ml_proto.decode(FR_HELLO_PKI)
    harness.ok(fr != nil, "test_decode_hello_pki_dm: decodes")
    harness.eq(fr["kind"], "packet")
    var p = fr["pkt"]
    harness.eq(p["from"], 0x1a2b3c9c, "from")
    harness.eq(p["to"], 0x2c3d4e5f, "to")
    harness.eq(p["id"], 1354162049, "id")
    harness.eq(p["rx_time"], 1796871725, "rx_time")
    harness.eq(p["hop_start"], 7, "hop_start")
    harness.eq(p["hop_limit"], 7, "hop_limit")
    harness.eq(p["want_ack"], true, "want_ack")
    harness.eq(p["pki"], true, "pki")
    harness.eq(size(p["pubkey"]), 32, "pubkey_len")
    eq_bytes(p["pubkey"], HELLO_KEY, "pubkey")
    harness.eq(p["decoded"], true, "decoded")
    harness.eq(p["portnum"], ml_proto.ML_PORT_TEXT, "portnum")
    harness.eq(size(p["payload"]), 5, "payload_len")
    harness.eq(p["payload"].asstring(), "Hello", "payload")
end

def test_decode_transport_mechanism()
    # the node marks what it received (field 21: LORA = 1); a broadcast vector
    # without the field, and our own locally made NAKs, read 0
    harness.eq(ml_proto.decode(FR_HELLO_PKI)["pkt"]["transport"], 1, "hello: LORA")
    harness.eq(ml_proto.decode(FR_ROUTING_ACK)["pkt"]["transport"], 1, "ack: LORA")
    harness.eq(ml_proto.decode(FR_BROADCAST)["pkt"]["transport"], 0, "broadcast: absent")

    # MQTT (5) and API (7), as a packet with only that field
    harness.eq(ml_proto.decode(bytes("1203A80105"))["pkt"]["transport"], 5, "mqtt")
    harness.eq(ml_proto.decode(bytes("1203A80107"))["pkt"]["transport"], 7, "api")
end

def test_decode_ha_dm_and_routing_ack()
    var txt = "WiCAN mesh test 1 from HA (coding session)"
    var fr = ml_proto.decode(FR_HA_DM_PKI)
    var p = fr["pkt"]
    harness.eq(p["from"], 0x3e4f5038, "ha: from")
    harness.eq(p["id"], 3616744782, "ha: id")
    harness.eq(p["pki"], true, "ha: pki")
    harness.eq(size(p["payload"]), size(txt), "ha: payload_len")
    harness.eq(p["payload"].asstring(), txt, "ha: payload")

    fr = ml_proto.decode(FR_ROUTING_ACK)
    p = fr["pkt"]
    harness.eq(fr["kind"], "packet", "ack: kind")
    harness.eq(p["portnum"], ml_proto.ML_PORT_ROUTING, "ack: portnum")
    harness.eq(p["request_id"], 4040969971, "ack: request_id")
    harness.eq(p["pki"], false, "ack: not pki")

    p = ml_proto.decode(FR_BROADCAST)["pkt"]
    harness.eq(p["to"], ml_proto.ML_NODE_BCAST, "broadcast: to")
    harness.eq(p["payload"].asstring(), "hello all", "broadcast: payload")
end

def test_decode_session_variants()
    var fr = ml_proto.decode(FR_MY_INFO)
    harness.eq(fr["kind"], "my_info", "test_decode_session_variants: my_info")
    harness.eq(fr["value"], 742215263, "my_node_num")

    fr = ml_proto.decode(FR_CONFIG_COMPLETE)
    harness.eq(fr["kind"], "config_complete", "config_complete")
    harness.eq(fr["value"], ml_proto.ML_WANT_NO_NODES, "config_complete_id")

    harness.eq(ml_proto.decode(FR_REBOOTED)["kind"], "rebooted", "rebooted")

    # queueStatus, and FromRadio field 19 (newer than our protobufs)
    harness.eq(ml_proto.decode(FR_QUEUE_STATUS)["kind"], "other", "queue_status")
    harness.eq(ml_proto.decode(FR_UNKNOWN_VARIANT)["kind"], "other", "unknown variant")
end

def test_decode_truncated_never_overruns()
    # every prefix: an exact-size copy (a read past it raises in Berry), and the
    # payload copy must fit in the prefix
    for n: 0 .. size(FR_HA_DM_PKI) - 1
        var copy = head(FR_HA_DM_PKI, n)
        var fr = ml_proto.decode(copy)
        if fr != nil
            harness.ok(size(fr["pkt"]["payload"]) <= n, "test_decode_truncated: payload inside")
        end
    end
    # a truncated packet is not "ok"
    harness.eq(ml_proto.decode(head(FR_HA_DM_PKI, size(FR_HA_DM_PKI) - 3)), nil,
               "test_decode_truncated: a truncated packet")
    # wire type 3 (group) is refused
    harness.eq(ml_proto.decode(bytes("0B")), nil, "test_decode_truncated: group")
    harness.eq(ml_proto.decode(nil), nil, "test_decode_truncated: NULL")
    # added: not bytes at all, and an empty body (ok: kind other)
    harness.eq(ml_proto.decode("abc"), nil, "test_decode_truncated: a string")
    harness.eq(ml_proto.decode(bytes())["kind"], "other", "test_decode_truncated: empty")
end

# ---- test_pb.c: encode

def test_encode_byte_exact()
    eq_bytes(ml_proto.frame_want_config(ml_proto.ML_WANT_NO_NODES), TX_WANT_CONFIG,
             "test_encode_byte_exact: want_config")
    eq_bytes(ml_proto.frame_heartbeat(), TX_HEARTBEAT, "test_encode_byte_exact: heartbeat")
    eq_bytes(ml_proto.frame_text(0x1a2b3c9c, 0x01020304, 0, true, "LOCK ok"), TX_TEXT_ACK,
             "test_encode_byte_exact: text ack")
    var x = rep(0x78, 201).asstring()
    eq_bytes(ml_proto.frame_text(ml_proto.ML_NODE_BCAST, 7, 2, false, x, 200),
             TX_TEXT_BCAST_CH2_200, "test_encode_byte_exact: 200 x on channel 2")
    # the same with the C's explicit length, and a big-room cap
    eq_bytes(ml_proto.frame_text(0x1a2b3c9c, 0x01020304, 0, true, "LOCK ok", 7, 300),
             TX_TEXT_ACK, "test_encode_byte_exact: len and cap")
end

def test_encode_refusals()
    var x = rep(0x78, 201).asstring()
    harness.eq(ml_proto.frame_text(1, 1, 0, false, x, 201, 300), nil, "201 bytes")
    harness.eq(ml_proto.frame_text(1, 1, 0, false, x), nil, "201 bytes, no len")
    harness.eq(ml_proto.frame_text(1, 1, 0, false, "abc", 3, 10), nil, "no room (10)")
    harness.eq(ml_proto.frame_text(1, 1, 0, false, nil, 3, 300), nil, "no text but a length")
    harness.eq(ml_proto.frame_want_config(1, 5), nil, "want_config in 5 bytes")
    harness.eq(ml_proto.frame_heartbeat(0), nil, "heartbeat in 0 bytes")
    # the exact fit works, one byte less does not
    harness.eq(size(ml_proto.frame_heartbeat(6)), 6, "heartbeat in exactly 6")
    harness.eq(ml_proto.frame_heartbeat(5), nil, "heartbeat in 5")
end

# ---- added: frame_packet with every option, utf8_cut, routing_error

def test_encode_packet_options()
    var key = bytes("404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F")
    var tx = {"to": 0x1a2b3c9c, "id": 0xdeadbeef, "channel": 5, "want_ack": true,
              "hop_limit": 3, "portnum": 256, "payload": bytes("010203"), "pki": true,
              "pubkey": key}
    # expected: an independent encoder (Python, from the field numbers)
    eq_bytes(ml_proto.frame_packet(tx),
             bytes("94C300420A40159C3C2B1A18052208088002120301020335EFBEADDE480350018201" +
                   "20404142434445464748494A4B4C4D4E4F505152535455565758595A5B5C5D5E5F880101"),
             "test_encode_packet_options: all options")
    eq_bytes(ml_proto.frame_packet({"to": 0x0102, "id": 0xFFFFFFFF, "channel": 255,
                                    "hop_limit": 7, "portnum": 0x12345678}),
             bytes("94C3001B0A19150201000018FF01220808F8ACD19101120035FFFFFFFF4807"),
             "test_encode_packet_options: channel 255, port 0x12345678, empty")

    # what the decoder reads back
    # frame_packet writes a ToRadio (packet = field 1); the node's FromRadio has it as 2
    var body = tail(ml_proto.frame_packet(tx), 4)
    body[0] = 0x12
    var fr = ml_proto.decode(body)
    var p = fr["pkt"]
    harness.eq([fr["kind"], p["to"], p["id"], p["channel"], p["hop_limit"], p["want_ack"],
                p["pki"], p["portnum"]],
               ["packet", 0x1a2b3c9c, 0xdeadbeef, 5, 3, true, true, 256], "round trip")
    eq_bytes(p["pubkey"], key, "round trip: pubkey")
    eq_bytes(p["payload"], bytes("010203"), "round trip: payload")

    # the 200-byte payload on a binary port fits; 201 does not
    harness.eq(size(ml_proto.frame_packet({"payload": rep(0x55, 200)})) > 200, true, "200")
    harness.eq(ml_proto.frame_packet({"payload": rep(0x55, 201)}), nil, "201")
    harness.eq(ml_proto.frame_packet({"hop_limit": 8}), nil, "hop_limit 8")
    harness.eq(ml_proto.frame_packet({"pubkey": rep(1, 31)}), nil, "a short pubkey")
    harness.eq(ml_proto.frame_packet(nil), nil, "no tx")
    harness.eq(ml_proto.frame_packet({"to": 1}, 10), nil, "no room")
    # frame_data is frame_packet with a port
    eq_bytes(ml_proto.frame_data(0x1a2b3c9c, 0x01020304, 0, true, 1, bytes("4C4F434B206F6B")),
             TX_TEXT_ACK, "frame_data on port 1 is the text")
end

def test_utf8_cut()
    harness.eq(ml_proto.utf8_cut("hello"), 5, "short")
    harness.eq(ml_proto.utf8_cut(rep(0x61, 200)), 200, "exactly 200")
    harness.eq(ml_proto.utf8_cut(rep(0x61, 300)), 200, "300 ASCII")
    # 150 x e-acute (2 bytes each): byte 200 starts a character
    var two = bytes()
    for i: 1 .. 150
        two += bytes("C3A9")
    end
    harness.eq(ml_proto.utf8_cut(two), 200, "pairs: cut between characters")
    # one ASCII byte first: byte 200 is a continuation byte, back up to 199
    harness.eq(ml_proto.utf8_cut(bytes("61") + two), 199, "pairs shifted: back up one")
    # a 4-byte character over the cut: 198 ASCII + a 4-byte one (198..201)
    harness.eq(ml_proto.utf8_cut(rep(0x61, 198) + bytes("F09F9880") + rep(0x61, 5)), 198,
               "an emoji over the cut")
    # a string argument, and an explicit length
    harness.eq(ml_proto.utf8_cut("abc", 2), 2, "len given, short")
    harness.eq(ml_proto.utf8_cut(rep(0x61, 300).asstring(), 250), 200, "len given, long")
    harness.eq(ml_proto.utf8_cut(""), 0, "empty")
end

def test_routing_error()
    harness.eq(ml_proto.routing_error(bytes("1800")), [true, 0], "ack")
    harness.eq(ml_proto.routing_error(bytes("1806")), [true, 6], "NO_CHANNEL")
    harness.eq(ml_proto.routing_error(bytes("1822")), [true, 0x22], "PKI_FAILED")
    harness.eq(ml_proto.routing_error(bytes("1823")), [true, 0x23], "PKI_UNKNOWN_PUBKEY")
    harness.eq(ml_proto.routing_error(bytes("1827")), [true, 0x27], "PKI_SEND_FAIL")
    harness.eq(ml_proto.routing_error(bytes("1800220816ac4f4e16b9e597")),
               [true, 0], "the car's ACK with a newer field 4")
    harness.eq(ml_proto.routing_error(bytes("182208011806")), [true, 6], "twice: the last wins")
    harness.eq(ml_proto.routing_error(bytes()), [true, 0], "empty: ok, NONE")
    harness.eq(ml_proto.routing_error(nil), [true, 0], "NULL, 0: ok")
    harness.eq(ml_proto.routing_error(bytes("18"))[0], false, "a cut varint")
    harness.eq(ml_proto.routing_error(bytes("0B"))[0], false, "a group")
    # field 3 as a LEN is skipped, not an error
    harness.eq(ml_proto.routing_error(bytes("1A0101")), [true, 0], "field 3 with another wire type")
    # a real ROUTING ack, through decode
    var p = ml_proto.decode(FR_ROUTING_ACK)["pkt"]
    harness.eq(ml_proto.routing_error(p["payload"]), [true, 0], "FR_ROUTING_ACK's payload")
end

# ---- the known differences from the C walker (wire.fields' limits). Each is a
# frame the C accepts and ml_proto.decode refuses; pinned here so a change shows

def test_wire_limits_known_differences()
    # more than 64 fields in one message: the C skips them all
    var m = bytes()
    for i: 1 .. 65
        wire.put_tag(m, 30, 0)
        wire.put_varint(m, 1)
    end
    var frame = bytes()
    wire.put_tag(frame, 2, 2)
    wire.put_varint(frame, size(m))
    frame += m
    harness.eq(ml_proto.decode(frame), nil, "KNOWN DIFFERENCE: 65 fields in a packet (C: ok)")
    harness.eq(ml_proto.decode(head(m, 192))["kind"], "other", "64 fields at the top are fine")
    # a 10-byte varint whose last byte is above 1 (the C drops the high bits)
    harness.eq(ml_proto.decode(bytes("60FFFFFFFFFFFFFFFFFF7F")), nil,
               "KNOWN DIFFERENCE: 10th varint byte 0x7F (C: ok)")
    harness.eq(ml_proto.decode(bytes("60CDFFFFFFFFFFFFFFFF01"))["kind"], "other",
               "a negative int32 (10 bytes, last 0x01) is fine")
end

# ---- test_fuzz.c: the decoders, fixed seed (the C's xorshift32, 0x2545F491)

var fz_state = 0x2545F491

def fz_rnd()
    var x = fz_state
    x = (x ^ (x << 13)) & 0xFFFFFFFF
    x = x ^ (x >> 17)
    x = (x ^ (x << 5)) & 0xFFFFFFFF
    fz_state = x
    return x
end

def fz_mutate(seed)
    var work = seed.copy()
    var n = size(work)
    var at = fz_rnd() % n
    var kind = fz_rnd() % 6
    if kind == 0                                    # flip 1..3 bits
        for k: 0 .. fz_rnd() % 3
            var i = fz_rnd() % n
            work[i] = work[i] ^ (1 << (fz_rnd() % 8))
        end
    elif kind == 1                                  # a random byte
        work[at] = fz_rnd() & 0xFF
    elif kind == 2                                  # a rewritten tag
        work[at] = (((fz_rnd() % 20) << 3) | (fz_rnd() % 8)) & 0xFF
    elif kind == 3                                  # a random (large) length
        work[at] = 0x80 | (fz_rnd() % 0x80)
    elif kind == 4                                  # a run of continuation bytes
        var k = at
        while k < n && k < at + 12
            work[k] = 0xFF
            k += 1
        end
    else                                            # cut anywhere, then noise
        work.resize(at)
        work.add(fz_rnd() & 0xFF, 1)
    end
    return work
end

var fz_runs = 0

# one input through the decoders; nothing may raise, and what comes out is
# inside the input and the right size
def fz_run(b)
    var n = size(b)
    fz_runs += 1
    var fr = ml_proto.decode(b)
    if fr != nil
        var p = fr["pkt"]
        harness.ok(size(p["payload"]) <= n, "test_fuzz: payload inside the input")
        harness.ok(p["pubkey"] == nil || size(p["pubkey"]) <= 32, "test_fuzz: pubkey_len <= 32")
        harness.ok(fr["value"] >= 0 && fr["value"] <= 0xFFFFFFFF, "test_fuzz: value is a uint32")
    end
    var re = ml_proto.routing_error(b)
    if !re[0]
        harness.ok(n > 0, "test_fuzz: only a non-empty one is malformed")
    end
end

def test_decoders_survive_truncation_and_mutation()
    var seeds = [FR_MY_INFO, FR_CONFIG_COMPLETE, FR_UNKNOWN_VARIANT, FR_HELLO_PKI, FR_HA_DM_PKI,
                 FR_ROUTING_ACK, FR_QUEUE_STATUS, FR_BROADCAST, FR_REBOOTED, FR_CARRIER,
                 TX_WANT_CONFIG, TX_HEARTBEAT, TX_TEXT_ACK, TX_TEXT_BCAST_CH2_200]
    fz_runs = 0
    for s: seeds
        fz_run(s)
        for cut: 0 .. size(s)
            fz_run(head(s, cut))
        end
        for m: 0 .. 39
            fz_run(fz_mutate(s))
        end
    end
    harness.ok(fz_runs > 1000, "test_fuzz: enough runs")
end

def test_decoders_survive_random_garbage()
    for round: 0 .. 59
        var n = fz_rnd() % 512
        var junk = bytes()
        for i: 1 .. n
            junk.add(fz_rnd() & 0xFF, 1)
        end
        fz_run(junk)
    end
end

# Routing payloads, not whole frames
def test_routing_error_survives_mutation()
    var seeds = [bytes("1800"), bytes("1806"), bytes("1822"), bytes("1823"), bytes("1827"),
                 bytes("1800220816ac4f4e16b9e597"), bytes("182208011806")]
    for s: seeds
        for cut: 0 .. size(s)
            ml_proto.routing_error(head(s, cut))
        end
        for m: 0 .. 199
            var b = fz_mutate(s)
            var re = ml_proto.routing_error(b)
            if !re[0]
                harness.ok(size(b) > 0, "test_fuzz: only a non-empty one is malformed")
            end
        end
    end
end

test_decode_hello_pki_dm()
test_decode_transport_mechanism()
test_decode_ha_dm_and_routing_ack()
test_decode_session_variants()
test_decode_truncated_never_overruns()
test_encode_byte_exact()
test_encode_refusals()
test_encode_packet_options()
test_utf8_cut()
test_routing_error()
test_wire_limits_known_differences()
test_decoders_survive_truncation_and_mutation()
test_decoders_survive_random_garbage()
test_routing_error_survives_mutation()
