# ml_stream: the framing and sync-guard cases of mesh_link's host tests, case by case.
# Ported from host_test/main/test_pb.c (the framing and sync-guard cases) and the
# stream part of test_fuzz.c, with test_vectors.h (real 2.8.1 frames), volt-build
# meatpi-components 948d020, 2026-12-27. Added: feed() against the byte-by-byte path.

var ml_stream = harness.source("stream.be")
var ml_proto = harness.source("proto.be")

# ---- test_vectors.h (the ones used here)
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
var FR_BROADCAST = bytes("12220D7856341215FFFFFFFF220D0801120968656C6C6F20616C6C352A00000048037803")
var FR_CARRIER = bytes(
    "127F0DDEC0AD0B15FFFFFFFF226E0801126A94C3006612640D9C3C2B1A155F4E3D2C220B08011205" +
    "48656C6C6F48013581DFB6503D2D161A6B45000034414807500160CDFFFFFFFFFFFFFFFF01780782" +
    "01205E1F2A7C3B9D4E608172A3B4C5D6E7F80912A3B4C5D6E7F8091A2B3C4D5E6F0A88010198019C" +
    "01A801013563000000")
var TX_WANT_CONFIG = bytes("94C3000418AC9E04")
var TX_HEARTBEAT = bytes("94C300023A00")


# ---- helpers

var sync_forged_from = 0x1a2b3c9c
var FR_CARRIER_FORGED_AT = 18       # offset of the forged 0x94 in the body

# the stream header and a body, as the node writes a frame
def frame_of(body)
    var n = size(body)
    var f = bytes("94C3")
    f.add(n >> 8, 1)
    f.add(n & 0xFF, 1)
    return f + body
end

def tail(b, from)
    return b[from .. size(b) - 1]
end

# feed a whole buffer to a reassembler; the frames that came out
def reasm_feed(r, b)
    var out = []
    for i: 0 .. size(b) - 1
        var f = ml_stream.reasm_byte(r, b[i])
        if f != nil
            out.push(f)
        end
    end
    return out
end

# test_pb.c sfeed(): through the guard, byte by byte; count the frames and note
# whether a decoded frame was the forged one (a DM from the allowed sender)
def sfeed(s, b, st)
    var frames = 0
    for i: 0 .. size(b) - 1
        var got = ml_stream.byte(s, b[i])
        if got != nil
            frames += 1
            var fr = ml_proto.decode(got)
            if fr != nil && fr["kind"] == "packet" && fr["pkt"]["from"] == sync_forged_from
                st["forged"] = true
            end
        end
    end
    return frames
end

# ---- test_pb.c: framing

def test_reasm_frames_and_log_text()
    var r = ml_stream.reasm()
    var s = bytes().fromstring("INFO log\r\n")       # log text
    s.add(0x94, 1)                                    # stray 0x94
    s.add(0x78, 1)                                    # 'x'
    s += TX_HEARTBEAT
    s += TX_WANT_CONFIG
    var f = reasm_feed(r, s)
    harness.eq(size(f), 2, "test_reasm_frames_and_log_text: two frames")
    harness.eq(f[0].tohex(), tail(TX_HEARTBEAT, 4).tohex(), "first body")
    harness.eq(size(f[1]), size(TX_WANT_CONFIG) - 4, "test_reasm_frames_and_log_text: last len")
    harness.eq(f[1].tohex(), tail(TX_WANT_CONFIG, 4).tohex(), "last body")
    harness.eq(r.body.tohex(), f[1].tohex(), "r.body is the last body")
    harness.eq(r.loose, 12, "test_reasm_frames_and_log_text: 10 + 0x94 + x")
end

def test_reasm_bad_length_resyncs()
    var r = ml_stream.reasm()
    harness.eq(size(reasm_feed(r, bytes("94C30201"))), 0, "513 > max: no frame")
    harness.eq(r.bad_len, 1, "test_reasm_bad_length_resyncs: bad_len")
    harness.eq(size(reasm_feed(r, TX_HEARTBEAT)), 1, "a heartbeat after the bad length")

    # an empty frame completes nothing and does not stall the next one
    harness.eq(size(reasm_feed(r, bytes("94C30000"))), 0, "an empty frame")
    harness.eq(size(reasm_feed(r, TX_HEARTBEAT)), 1, "a heartbeat after the empty frame")

    # 0x94 0x94 0xC3: the second 0x94 starts the frame
    harness.eq(size(reasm_feed(r, bytes("94"))), 0, "a lone 0x94")
    harness.eq(size(reasm_feed(r, TX_HEARTBEAT)), 1, "its next 0x94 starts the frame")
end

# ---- test_pb.c: the sync guard

def test_stream_aligned_carrier_is_one_frame()
    var s = ml_stream.state()
    var st = {"forged": false}
    var f = frame_of(FR_CARRIER)

    ml_stream.gap(s)
    harness.eq(sfeed(s, f, st), 1, "test_stream_aligned_carrier_is_one_frame: one frame")
    harness.ok(!st["forged"], "not forged")
    harness.ok(s.synced, "still synced")
    harness.eq(s.desyncs, 0, "no desync")
end

def test_stream_no_gap_no_frames()
    var s = ml_stream.state()
    var st = {"forged": false}
    var f = frame_of(FR_CARRIER)
    var rest = tail(f, 4 + FR_CARRIER_FORGED_AT)

    # not synced (attach mid-stream): everything is discarded, even a stream
    # that STARTS at the forged frame
    harness.eq(sfeed(s, rest, st), 0, "test_stream_no_gap_no_frames: no frame")
    harness.ok(!st["forged"], "not forged")
    harness.eq(s.discarded, size(rest), "every byte discarded")
end

def test_stream_drop_mid_frame_desyncs()
    var s = ml_stream.state()
    var st = {"forged": false}
    var f = frame_of(FR_CARRIER)
    var rest = tail(f, 4 + FR_CARRIER_FORGED_AT)

    # a chunk lost right before the forged frame: the rest (which starts
    # exactly at the forged 0x94) must not produce it
    ml_stream.gap(s)
    harness.eq(sfeed(s, f[0 .. 9], st), 0, "test_stream_drop_mid_frame_desyncs: 10 bytes in")
    ml_stream.lost(s)
    harness.eq(sfeed(s, rest, st), 0, "the rest comes out as nothing")
    harness.ok(!st["forged"], "not forged")
    harness.eq(s.desyncs, 1, "one desync")

    # the next quiet gap resyncs; a real frame then comes out
    ml_stream.gap(s)
    harness.eq(sfeed(s, TX_HEARTBEAT, st), 1, "a real frame after the gap")
end

def test_stream_loose_byte_desyncs()
    var s = ml_stream.state()
    var st = {"forged": false}
    var f = frame_of(FR_HELLO_PKI)

    # synced, one stray byte between frames (lost alignment): the forged frame
    # right behind it is discarded
    ml_stream.gap(s)
    harness.eq(sfeed(s, bytes("42"), st), 0, "test_stream_loose_byte_desyncs: stray byte")
    harness.ok(!s.synced, "no longer synced")
    harness.eq(sfeed(s, f, st), 0, "the frame behind it is discarded")
    harness.ok(!st["forged"], "not forged")

    # a bad length is lost alignment too
    ml_stream.gap(s)
    harness.eq(sfeed(s, bytes("94C37FFF"), st), 0, "bad length: no frame")
    harness.ok(!s.synced, "bad length: not synced")

    # a gap in the middle of a frame counts, and restarts clean
    ml_stream.gap(s)
    harness.eq(sfeed(s, f[0 .. 19], st), 0, "20 bytes of a frame")
    var d = s.desyncs
    ml_stream.gap(s)
    harness.eq(s.desyncs, d + 1, "a gap inside a frame counts")
    harness.eq(sfeed(s, TX_HEARTBEAT, st), 1, "a clean frame after it")
end

def test_stream_silent_hole_is_caught_at_the_end()
    var s = ml_stream.state()
    var st = {"forged": false}

    # bytes lost before they reached us, with no loss signal: a short bogus
    # "frame" completes, and the very next bytes are the forged frame inside
    # the carrier's payload, then the carrier's tail
    var bogus = bytes("94C300020801")
    var buf = bogus + tail(FR_CARRIER, FR_CARRIER_FORGED_AT)
    ml_stream.gap(s)

    # stop right after the forged frame came out: remember its epoch
    var forged_end = size(bogus) + 4 + size(FR_HELLO_PKI)
    harness.eq(sfeed(s, buf[0 .. forged_end - 1], st), 2,
               "test_stream_silent_hole_is_caught_at_the_end: bogus + forged")
    harness.ok(st["forged"], "the stream level CAN be fooled...")
    var epoch = s.epoch
    harness.ok(ml_stream.confirm(s, epoch), "confirmed before the tail")

    # ...but the carrier's tail (its id field) follows before any quiet
    sfeed(s, tail(buf, forged_end), st)
    harness.ok(!ml_stream.confirm(s, epoch), "...the tail breaks it")

    # a clean frame and a quiet line confirm
    ml_stream.gap(s)
    harness.eq(sfeed(s, TX_HEARTBEAT, st), 1, "a clean frame")
    harness.ok(ml_stream.confirm(s, s.epoch), "a clean frame and a quiet line confirm")
    # a half frame at the quiet does not
    sfeed(s, TX_HEARTBEAT[0 .. 2], st)
    harness.ok(!ml_stream.confirm(s, s.epoch), "a half frame does not")
end

# ---- added: feed(), the chunked path, against the byte-by-byte one

# the same bytes both ways: frames, epochs and every counter must agree
def same_both_ways(b, gap_first, label)
    var a = ml_stream.state()
    var c = ml_stream.state()
    var fa = []
    if gap_first
        ml_stream.gap(a)
        ml_stream.gap(c)
    end
    for i: 0 .. size(b) - 1
        var f = ml_stream.byte(a, b[i])
        if f != nil
            fa.push([f, a.epoch])
        end
    end
    var fc = ml_stream.feed(c, b)
    harness.eq(size(fc), size(fa), label + ": frame count")
    for i: 0 .. size(fa) - 1
        harness.eq(fc[i][0].tohex(), fa[i][0].tohex(), label + ": frame body")
        harness.eq(fc[i][1], fa[i][1], label + ": frame epoch")
    end
    harness.eq([c.synced, c.epoch, c.desyncs, c.discarded, c.r.loose, c.r.bad_len, c.r.state],
               [a.synced, a.epoch, a.desyncs, a.discarded, a.r.loose, a.r.bad_len, a.r.state],
               label + ": counters")
end

def test_feed_chunks()
    var s = ml_stream.state()
    ml_stream.gap(s)
    var stream = TX_HEARTBEAT + TX_WANT_CONFIG + frame_of(FR_HELLO_PKI) + TX_HEARTBEAT
    # the whole stream in one chunk, and in chunks of 1, 3 and 50
    for k: [1, 3, 50, 1000]
        var t = ml_stream.state()
        ml_stream.gap(t)
        var got = []
        var i = 0
        while i < size(stream)
            var e = i + k - 1
            if e > size(stream) - 1
                e = size(stream) - 1
            end
            got += ml_stream.feed(t, stream[i .. e])
            i = e + 1
        end
        harness.eq(size(got), 4, "test_feed_chunks: four frames, chunk " + str(k))
        harness.eq(got[0][0].tohex(), tail(TX_HEARTBEAT, 4).tohex(), "frame 0")
        harness.eq(got[2][0].tohex(), FR_HELLO_PKI.tohex(), "frame 2")
        harness.eq(got[3][1], 0, "epoch 0")
        harness.eq(t.desyncs, 0, "no desync")
    end
    same_both_ways(stream, true, "test_feed_chunks: clean")
    same_both_ways(bytes("4142") + stream, true, "test_feed_chunks: loose bytes first")
    same_both_ways(stream, false, "test_feed_chunks: not synced")
end

def test_feed_epoch_and_confirm()
    # the add-on's use: frames carry the epoch they came out in, and confirm()
    # judges them at the next quiet gap
    var s = ml_stream.state()
    ml_stream.gap(s)
    var got = ml_stream.feed(s, TX_HEARTBEAT)
    harness.eq(size(got), 1, "test_feed_epoch_and_confirm: one frame")
    harness.ok(ml_stream.confirm(s, got[0][1]), "confirmed at the quiet")
    ml_stream.feed(s, bytes("42"))
    harness.ok(!ml_stream.confirm(s, got[0][1]), "a stray byte breaks it")
end

# ---- test_fuzz.c: the framing and sync-guard parts, fixed seed (the C's
# xorshift32, 0x2545F491)

var fz_state = 0x2545F491

def fz_rnd()
    var x = fz_state
    x = (x ^ (x << 13)) & 0xFFFFFFFF
    x = x ^ (x >> 17)
    x = (x ^ (x << 5)) & 0xFFFFFFFF
    fz_state = x
    return x
end

# the C's mutate(): a copy of the seed with one kind of damage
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
var fz_frames_out = 0

# one input through the stream: raw after a gap, then as a frame body
def fz_run(b)
    var n = size(b)
    var s = ml_stream.state()
    fz_runs += 1
    ml_stream.gap(s)
    for i: 0 .. n - 1
        var got = ml_stream.byte(s, b[i])
        if got != nil
            harness.ok(size(got) <= 512, "test_fuzz: a frame is at most 512")
            fz_frames_out += 1
            ml_proto.decode(got)
        end
    end
    if n <= 512
        ml_stream.gap(s)
        var got = nil
        var head = bytes("94C3")
        head.add(n >> 8, 1)
        head.add(n & 0xFF, 1)
        for i: 0 .. 3
            got = ml_stream.byte(s, head[i])
        end
        for i: 0 .. n - 1
            got = ml_stream.byte(s, b[i])
        end
        if n > 0
            harness.ok(got != nil && size(got) == n, "test_fuzz: a clean frame comes out whole")
            harness.eq(got.tohex(), b.tohex(), "test_fuzz: ... with its own bytes")
            fz_frames_out += 1
        end
    end
    # the chunked path must agree with the byte path on every input
    same_both_ways(b, true, "test_fuzz: feed")
end

def test_stream_survives_truncation_and_mutation()
    var seeds = [FR_HELLO_PKI, FR_HA_DM_PKI, FR_ROUTING_ACK, FR_BROADCAST, FR_CARRIER,
                 TX_HEARTBEAT, TX_WANT_CONFIG, frame_of(FR_HELLO_PKI)]
    fz_runs = 0
    fz_frames_out = 0
    for s: seeds
        fz_run(s)
        for cut: 0 .. size(s)
            fz_run(cut > 0 ? s[0 .. cut - 1] : bytes())
        end
        for m: 0 .. 19
            fz_run(fz_mutate(s))
        end
    end
    harness.ok(fz_runs > 500, "test_fuzz: enough runs")
    harness.ok(fz_frames_out > 0, "test_fuzz: frames came out")
end

def test_stream_survives_random_garbage()
    for round: 0 .. 14
        var n = fz_rnd() % 512
        var junk = bytes()
        for i: 0 .. n - 1
            junk.add(fz_rnd() & 0xFF, 1)
        end
        fz_run(junk)
    end
end

test_reasm_frames_and_log_text()
test_reasm_bad_length_resyncs()
test_stream_aligned_carrier_is_one_frame()
test_stream_no_gap_no_frames()
test_stream_drop_mid_frame_desyncs()
test_stream_loose_byte_desyncs()
test_stream_silent_hole_is_caught_at_the_end()
test_feed_chunks()
test_feed_epoch_and_confirm()
test_stream_survives_truncation_and_mutation()
test_stream_survives_random_garbage()
