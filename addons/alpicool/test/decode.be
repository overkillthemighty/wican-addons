# decode.be: frames, sums, chunks and the status layout. The vectors are the
# ones the reference project tests with (Gruni22/alpicool_ha_ble,
# tests/test_tools_protocol.py and tests/test_api.py): captures from the
# BrassMonkeyFridgeMonitor and esphome-alpicool notes, a MAENTUM IceCubeX
# capture, and the integration's own status payloads.
var DR = harness.source("decode.be")
var D = DR[0]
var R = DR[1]

def H(s) return bytes(s) end
def frames(hex)
    var r = R()
    return r.feed(H(hex))
end

var BM_STATUS_1 = "FEFE150100010000F114EC02000000000000F3640C03056C"
var BM_STATUS_2 = "FEFE150100010000EC14EC02000000000000F77F0B010583"
var BM_SET = "FEFE1102" + "00010002EC14EC02000000000000" + "0400"
var BM_SET_ANSWER = "FEFE150200010002EC14EC02000000000000F77F0B010586"
var ICECUBE = "FEFE2D01000101020414EC020000FDFD00000564" +
              "0E06000000000000000080000A00000000000000" +
              "0000000000000635"

# ---- building
harness.eq(D.query().tohex(), "FEFE03010200", "query")
harness.eq(D.bind().tohex(), "FEFE030001FF", "bind")
harness.eq(D.set_target("left", -18).tohex(), "FEFE0405EE02F3", "left to -18 (NE)")
harness.eq(D.set_target("left", -20).tohex(), "FEFE0405EC02F1", "left to -20 (BM)")
var f = D.set_target("right", 3)
harness.eq(f[3], 6, "right zone: command 6")
harness.eq(f[4], 3)
harness.eq(D.sum16(H("FFFF")), 0x1FE)
harness.eq(D.sum16(bytes()), 0)
# the sum wraps at 16 bits
var big = bytes()
for i: 1 .. 300 big.add(0xFF, 1) end
harness.eq(D.sum16(big), (300 * 255) & 0xFFFF)

# the app's SET: everything copied from the last status, battery saver to high
var p2 = frames(BM_STATUS_2)[0]["payload"]
harness.eq(D.set_all(p2, {"saver": 2}).tohex(), BM_SET, "SET as the app sends it (BM)")
var off = D.set_all(p2, {"on": false})
harness.eq(off[5], 0, "power off: byte 1 of the data")
harness.eq(off[2], 17, "14 data bytes")
harness.eq(D.set_all(bytes("00"), {}), nil, "no status: no SET")

# ---- chunks
var c = D.chunks(H("000102030405060708090A0B0C0D0E0F101112131415161718"), 20)
harness.eq(size(c), 2)
harness.eq(size(c[0]), 20)
harness.eq(c[1].tohex(), "1415161718")
harness.eq(size(D.chunks(D.query(), 20)), 1, "a short frame: one write")
harness.eq(size(D.chunks(big, 20)), 15)

# ---- the status (BM_STATUS_1: on, max, -15 set, -20..20, -13 now, 100 %, 12.3 V)
var fr = frames(BM_STATUS_1)
harness.eq(size(fr), 1)
harness.eq(fr[0]["cmd"], 1)
harness.eq(fr[0]["sum"], "ok")
harness.eq(D.is_status(1, size(fr[0]["payload"])), true)
var s = D.status(fr[0]["payload"])
harness.eq(s["locked"], false)
harness.eq(s["on"], true)
harness.eq(s["eco"], false)
harness.eq(s["saver"], 0)
harness.eq(s["left_target"], -15)
harness.eq(s["temp_max"], 20)
harness.eq(s["temp_min"], -20)
harness.eq(s["left_hyst"], 2)
harness.eq(s["unit"], 0)
harness.eq(s["left_temp"], -13)
harness.eq(s["bat_pct"], 100)
harness.eq(s["bat_v"], 12.3)
harness.eq(s["dual"], false)
harness.eq(s.find("run_status"), nil)
harness.eq(D.range(s), [-20, 20])

s = D.status(frames(BM_STATUS_2)[0]["payload"])
harness.eq(s["bat_pct"], nil, "0x7F: battery unknown")
harness.eq(s["bat_v"], 11.1)
harness.eq(s["left_temp"], -9)

# the integration's own payloads (tests/test_api.py)
var SINGLE = "00010002FB14EC01000000000000FD570C06"
harness.eq(size(H(SINGLE)), 18)
s = D.status(H(SINGLE))
harness.eq(s["left_target"], -5)
harness.eq(s["left_temp"], -3)
harness.eq(s["temp_min"], -20)
harness.eq(s["bat_pct"], 87)
harness.eq(s["saver"], 2)
harness.eq(s["bat_v"], 12.6)
var DUAL = SINGLE + "F600000100000000F801"
s = D.status(H(DUAL))
harness.eq(s["dual"], true)
harness.eq(s["right_target"], -10)
harness.eq(s["right_temp"], -8)
harness.eq(s["run_status"], 1)
harness.eq(size(D.set_all(H(DUAL), {"on": false})), 31, "dual SET: 25 data bytes")
harness.eq(size(D.chunks(D.set_all(H(DUAL), {"on": false}), 20)), 2, "two writes")
var LONG1 = SINGLE + "00000000000000008000"
s = D.status(H(LONG1))
harness.eq(s["dual"], false, "0x80: no second zone")
harness.eq(s["run_status"], 0)
harness.eq(size(D.set_all(H(LONG1), {"on": false})), 20, "single SET, one write")
harness.eq(D.status(H("0001")), nil, "too short")
harness.eq(D.status("x"), nil, "not bytes")

# the IceCubeX capture: a long single zone status
fr = frames(ICECUBE)
harness.eq(size(fr), 1)
harness.eq(fr[0]["sum"], "ok")
s = D.status(fr[0]["payload"])
harness.eq(s["on"], true)
harness.eq(s["locked"], false)
harness.eq(s["left_target"], 4)
harness.eq(s["left_temp"], 5)
harness.eq(s["bat_v"], 14.6)
harness.eq(s["dual"], false)
harness.eq(s["run_status"], 0)

# signed bytes
harness.eq(D.s8(0x7F), 127)
harness.eq(D.s8(0x80), -128)
harness.eq(D.s8(0xFF), -1)
harness.eq(D.s8(0), 0)

# Fahrenheit and a range the fridge does not give
s = D.status(H("00010000" + "28" + "0000" + "02000100000000" + "25" + "7F0C00"))
harness.eq(s["unit"], 1)
harness.eq(D.range(s), [-22, 68], "no usable range: the default in F")

# ---- reassembly
var r = R()
harness.eq(size(r.feed(H(BM_STATUS_1)[0 .. 19])), 0, "20 bytes: waiting")
fr = r.feed(H(BM_STATUS_1)[20 ..])
harness.eq(size(fr), 1, "20 + 4: one frame")
harness.eq(fr[0]["raw"].tohex(), BM_STATUS_1)
# split at every byte
var whole = H(BM_STATUS_1)
for cut: 1 .. size(whole) - 1
    r = R()
    harness.eq(size(r.feed(whole[0 .. cut - 1])), 0)
    fr = r.feed(whole[cut ..])
    harness.eq(size(fr), 1, "cut at " + str(cut))
end
# the echo of a SET and the new status in one notification
fr = frames(BM_SET + BM_SET_ANSWER)
harness.eq(size(fr), 2)
harness.eq(D.is_status(fr[0]["cmd"], size(fr[0]["payload"])), false, "14 byte echo")
harness.eq(D.is_status(fr[1]["cmd"], size(fr[1]["payload"])), true, "18 byte status")
# junk, a lone FE kept, a bad length skipped
r = R()
fr = r.feed(H("0011FE" + BM_STATUS_1))
harness.eq(size(fr), 1)
harness.eq(r.junk, 3)
r = R()
harness.eq(size(r.feed(H("00FE"))), 0)
harness.eq(size(r.feed(whole[1 ..])), 1, "the trailing FE started the header")
fr = frames("FEFE01" + BM_STATUS_1)
harness.eq(size(fr), 1, "length 1: resynced")
harness.eq(fr[0]["raw"].tohex(), BM_STATUS_1)
# sums: doubled and wrong are accepted and marked
var body = whole[0 .. size(whole) - 3]
var dbl = (D.sum16(body) * 2) & 0xFFFF
var bd = body.copy()
bd.add(dbl >> 8, 1)
bd.add(dbl & 0xFF, 1)
harness.eq(R().feed(bd)[0]["sum"], "doubled")
bd = body.copy() + H("1234")
fr = R().feed(bd)
harness.eq(fr[0]["sum"], "bad")
harness.eq(D.status(fr[0]["payload"])["left_target"], -15)
# the bind answer
fr = frames("FEFE0400010201")
harness.eq(fr[0]["cmd"], 0)
harness.eq(fr[0]["payload"].tohex(), "01")
harness.eq(fr[0]["sum"], "ok")
harness.eq(D.is_status(0, 1), false)
