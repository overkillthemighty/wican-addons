# ecoflow 0.1.0, the protocol against the reference (rabits/ha-ef-ble, Apache-2.0):
# the CRCs' check values, the frames and packets its Python code writes (computed
# with its own crc.py, packet.py, encpacket.py and pd335_sys_pb2 on the build box),
# the ECDH secret python-ecdsa computes for two fixed keys, the session key of
# _gen_session_key for three seeds, the key table's CRC-32, and the three Delta 3
# Max Plus reports of its tests/eflib/test_delta3_max_plus.py (the same
# DisplayPropertyUpload of pd335_sys as the Delta 3 Plus), with the values that
# test expects.
import string
if !harness.has_crypto() return end

var PR = harness.source("proto.be")
var E = PR[0]
var Reader = PR[1]
def hx(b) return string.tolower(b.tohex()) end

# ---- the CRCs: CRC-8 (poly 7) and CRC-16/ARC check values over "123456789"
var nine = bytes().fromstring("123456789")
harness.eq(E.crc8(nine, 9), 244)
harness.eq(E.crc16(nine, 0, 9), 47933)

# ---- ECDH on secp160r1 (python-ecdsa, fixed secret exponents)
var a_priv = bytes("001234567890abcdef1234567890abcdef12345678")
var a_pub = bytes("d463026b5115d49f639b1bb411b9a9af37aa79bef17c1e630abccc30e297d91d00ac4522cbc1f0fa")
var b_pub = bytes("ee0138ce6e402dc3ae32d0e271f6a2e44d20037b27cf4e943c28a9b43f2f354c721f5c7d772d5505")
var shared = crypto.ecdh_shared("secp160r1", a_priv, b_pub)
harness.eq(hx(shared), "3ac2134e922b89ca7bb0dbb96e7c48a16539feed")
var iv = crypto.md5(shared)
harness.eq(hx(iv), "fe7767062ba4ae0a9ade787c8cf86a63")

# ---- the handshake frames (SimplePacketAssembler.encode)
harness.eq(hx(E.frame(0, bytes("0100") + a_pub)),
           "5a5a00012c000100d463026b5115d49f639b1bb411b9a9af37aa79bef17c1e630abccc30e297d91d00ac4522cbc1f0fa6e09")
harness.eq(hx(E.frame(0, bytes("02"))), "5a5a000103000286c2")

# ---- the session key (connection.py _gen_session_key), from the add-on's table
harness.eq(hx(harness.call("session_key", bytes("0307"), bytes("000102030405060708090a0b0c0d0e0f"))),
           "8bfeff50aa69d401252dced3c9297cf9")
harness.eq(hx(harness.call("session_key", bytes("0fff"), bytes("f0e1d2c3b4a5968778695a4b3c2d1e0f"))),
           "3bf814df8d0b0255353c4b194e22b435")
harness.eq(hx(harness.call("session_key", bytes("0001"), bytes("55555555555555555555555555555555"))),
           "2bbbe7524ac9263fc6e216cd9cca90b0")
harness.eq(harness.call("session_key", bytes("ff00"), bytes("00000000000000000000000000000000")), nil,
           "a seed past the table's end")
var sk = bytes("8bfeff50aa69d401252dced3c9297cf9")

# the whole table: 65280 bytes, CRC-32 355368a8 (zlib.crc32 of keydata.py's data)
var KT = harness.source("keydata.be")
var KS = KT[0].concat()
harness.eq(size(KT[0]), 16, "16 strings")
var KZ = {}
for z: KT[1] KZ[z] = true end
harness.eq(size(KT[1]), 240, "zero bytes")
harness.eq(size(KS), 65280)
var c = 0
var i = 0
while i < size(KS)                      # 4 KB a call (crc), so in pieces
    var n = size(KS) - i < 4096 ? size(KS) - i : 4096
    var b = bytes().fromstring(KS[i .. i + n - 1])
    for j: 0 .. n - 1
        if KZ.contains(i + j) b[j] = 0 end
    end
    c = crc("crc32", b, c)
    i += n
end
harness.eq(string.format("%08x", c), "355368a8")

# ---- packets (Packet.to_bytes) and the login token
var tok = bytes().fromstring(crypto.md5("1234567890123456789" + "P351ZZ0000000001").tohex())
harness.eq(hx(tok), "3831344139434539463645444132383632334130353542414539443333364131")
harness.eq(hx(E.packet(0x21, 0x35, 0x35, 0x86, tok, 3)),
           "aa032000700d0000000000002135010135863831344139434539463645444132383632334130353542414539443333364131b2c5")
var st_pkt = E.packet(0x21, 0x35, 0x35, 0x89, bytes(), 3)
harness.eq(hx(st_pkt), "aa030000de0d00000000000021350101358930e4")
harness.eq(hx(E.config(76, 1)), "e00401", "ConfigWrite(cfg_ac_out_open=True)")
harness.eq(hx(E.config(76, 0)), "e00400")
harness.eq(hx(E.config(18, 1)), "900101")
harness.eq(hx(E.config(19, 0)), "980100")
harness.eq(hx(E.config(33, 80)), "880250")
harness.eq(hx(E.packet(0x20, 0x02, 0xFE, 0x11, E.config(76, 1), 0x13)), "aa130300430d00000000000020020101fe11e004013242")
harness.eq(hx(E.packet(0x20, 0x02, 0xFE, 0x11, E.config(18, 1), 0x13)), "aa130300430d00000000000020020101fe1190010130c9")
harness.eq(hx(E.packet(0x20, 0x02, 0xFE, 0x11, E.config(19, 0), 0x13)), "aa130300430d00000000000020020101fe1198010070cb")

# ---- encrypted frames (EncPacket with the session key and the IV)
harness.eq(hx(E.frame(1, crypto.aes_cbc_encrypt(sk, iv, st_pkt))),
           "5a5a10012200b4e99b220e285c240755a0cf2e9b54acfa89da46212a1d9f2b1b3203c42d94a0dfb2")
harness.eq(hx(E.frame(1, crypto.aes_cbc_encrypt(sk, iv, E.packet(0x21, 0x35, 0x35, 0x86, tok, 3)))),
           "5a5a100142002d50024f29b17e209a8528710b64e3efa9c442e0d6f69b189847070001b0e775b7e6237646ed036d572fedca604db7d7d67273340aa0d728dc354257a29b02756138")

# the station report request (delta3_plus.py) and the time answers (commands.py,
# for 1767225600 and zones 0, -5 h and +5.5 h)
harness.eq(hx(E.packet(0x21, 0x03, 0x03, 0x2F, bytes(), 3)), "aa030000de0d00000000000021030101032f6f3a")
var u = bytes()
wire.put_tag(u, 1, 0)
wire.put_varint(u, 1767225600)
harness.eq(hx(E.packet(0x21, 0x0B, 0x01, 0x55, u, 0x13)), "aa130600020d000000000000210b010101550880f2d6ca064c39")
harness.eq(hx(E.packet(0x21, 0x35, 0x01, 0x52, bytes("00b955690000"), 3)), "aa030600a00d00000000000021350101015200b9556900008439")
harness.eq(hx(E.packet(0x21, 0x35, 0x01, 0x53, bytes("00b95569fb00"), 3)), "aa030600a00d00000000000021350101015300b95569fb00d7c9")
harness.eq(hx(E.packet(0x21, 0x35, 0x01, 0x52, bytes("00b955690532"), 3)), "aa030600a00d00000000000021350101015200b95569053206bc")

# parse() reads back what packet() writes
var k = E.parse(E.packet(0x21, 0x35, 0x35, 0x86, tok, 3))
harness.eq([k["src"], k["dst"], k["set"], k["id"], k["ver"]], [0x21, 0x35, 0x35, 0x86, 3])
harness.eq(k["pl"], tok)

var CAP0 = "aa13ff00ab0d4cb80400000002210101fe15444c64cc4d744c0c7ec44d4cdc4de04ed44d4cec4d4c" +
    "844d4ca64b6c464a444d5c4d5444464a444d5c4f545e464a444e5c4d5444464a444e5c4f545ee444" +
    "4cfe444b09382f6319180ff4444dac444cdc454cd4454cfc474dd4404cd44170ec414ce4414c9641" +
    "4cd4424dd9434c4c8a0ed1434c4c840e8c438cf44ebc43b308b443b328dc5c59d45c5aec5c54e45c" +
    "56f95c4c4c8a0ef15c4c4c840eac5cb308a45cb328bc5c28b45c4cd45d4d845d4c9c5d4cd45a4ca4" +
    "544cbc544ce4574cfc574cf4574cdc504c9450f45bac50ec4abc50b153d4514dec514ce4519cfc9d" +
    "804ab470caccc844ce715c464a44b3b3b3b343464a44b3b3b3b343c4714cec174c3ae9"
var CAP1 = "aa133c017e0d4db80400000002210101fe15504d4d4d4d684d4d4d4d004d4d4d4d184d4d4d4d104d" +
    "4d4d4d284d4d4d4d25433d4d3543cd4c43c54f49e04f4d4d4d4da54f41bd4f4bb54f41e04e4d4d4d" +
    "4df84e4d4d4d4df8494d4d4d4da0494d4d4d4dbd494db5494dc54845dd4871e84b4d4d4d4d8f4541" +
    "4749454c5d454749454e5d5f8745414749454c5d454749454e5d5fb5454dcd4459c544298d444385" +
    "4443b8444d4d4d4dcd5c59c55c17dd5c4ca55c4dbd5c4d805f4d4d3d8c8d5b41805b4d4d4d4d9d5b" +
    "4c955b4dad5b4ca55b45bd5b71b55b43c85a4d4d4d4d87554d9d554d95554dad554dbd5441e5574c" +
    "fd574df5574d8d574d80574d4d4d4dbd574c8d514da5517f8f715947495d4c555447495d4f555447" +
    "4b454c5d4e556c87714747454d4d4d4d4d4d4d4d957143af715b47594d4d4d4d4d4d4d4d4d4d4d4d" +
    "4d4d4d4d4d4d4d4dd57043b5024c7b75"
var CAP2 = "aa13c200bb0d4eb80400000002210101fe15be4f4ea64d4ebe4d7cd64b4eee4b4ee64b4efe4b4ef6" +
    "4b4e8c4b5e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e864b4e9e4bd3cece56944b5c445e4e4e4e4e4e" +
    "4e4e4e4e4e4e4e4e4e4e4eae494ebc464e9e424ec643ee48de404ebe40f6599e544f965417ae544a" +
    "b6544ccc5569446bceced6d84aceceeed84a4ef9f64c8ef64ce6f84c4e4e4e4e4e4eb4d7b629deec" +
    "8ade4f4f4ec4555e0a7d0b7f1a0b1d1a7f7c7d7a7b787976de55d3cece56d6554eee554c9e52ae5c" +
    "9b6b4e4e4e4ec6014ed62e4febd6"
var CAPS = [CAP0, CAP1, CAP2]

var ENC_CAP0 = "5a5a100122015e772328ff209b775dc0f2588d385c4ae20dfcf4d69c12d13a119e02f42c7e2a4dd7" +
    "d837f93e954375d7fd26880938d55361fa7df8bd590d43cb51a270a593d7a415014b11952d4938bb" +
    "24c2006b23fcc2518da4cb9e224f19763ba9a4de90d3ee91cd98409a2faf5c5eb5e5fb87b644bfb7" +
    "a3fecfc5e315ac8ba15bde7bd642f52d31b2d1e43069a5b76a78bc6029d861bca6e239240cb1cf86" +
    "d835da0883734f2f3052bdab0dd8d5b62308e84924a977527cc3ff095a50fe281e1c0c49191ff634" +
    "e64b3d8224292928ee0c04a9b0f536ac88e9be9f66b246181253d4a6336dce402e563c364b764b00" +
    "a3242d5021162bf2cab12bb6722bea592a559cdbbffc1cb30a7070d1a23ca20e973e2ef56c268891" +
    "b3d6cecd81a5e698cb77f3999046b4a4"
var CAP0_PL = "0800288001380040328801009001ac02980100a00100c80100ea07200a060801100118080a060801" +
    "100318120a060802100118080a06080210031812a80800b208074574632f555443b80801e0080090" +
    "0900980900b00b01980c00980d3ca00d00a80d00da0d00980e01950f0000c6429d0f0000c842c00f" +
    "c0b802f00fff44f80fff64901015981016a01018a8101ab5100000c642bd100000c842e010ff44e8" +
    "10ff64f01064f81000981101c81100d01100981600e81800f01800a81b00b01b00b81b00901c00d8" +
    "1cb817e01ca006f01cfd1f981d01a01d00a81dd0b0d1cc06f83c86808408823d100a0608ffffffff" +
    "0f0a0608ffffffff0f883d00a05b00"

# ---- the reader: a report frame in three notifications, after 3 stray bytes
var r = Reader()
var f = bytes("00115A") + bytes(ENC_CAP0)
harness.eq(r.feed(f[0 .. 99]), [])
harness.eq(r.feed(f[100 .. 199]), [])
var got = r.feed(f[200 ..])
harness.eq(size(got), 1)
harness.eq(got[0][0], 1, "frame type 1: a packet")
harness.eq(r.junk, 3)
var plain = crypto.aes_cbc_decrypt(sk, iv, got[0][1])
harness.eq(hx(plain), CAP0, "decrypted: the captured packet")
k = E.parse(plain)
harness.eq([k["src"], k["dst"], k["set"], k["id"], k["ver"]], [0x02, 0x21, 0xFE, 0x15, 0x13])
harness.eq(hx(k["pl"]), CAP0_PL, "the payload, XORed with seq[0] as the reference reads it")

# two frames in one notification, the second with a wrong CRC, then a good one
var g = E.frame(0, bytes("02"))
var bad = E.frame(0, bytes("03"))
bad[-1] = bad[-1] ^ 0xFF
got = r.feed(g + bad + g)
harness.eq(size(got), 2)
harness.eq(r.bad, 1)
# a 5A 5A whose length runs past the data is skipped when a real frame follows
got = r.feed(bytes("5A5AFFFF0100") + g)
harness.eq(size(got), 1)
harness.eq(got[0][1], bytes("02"))

# ---- the reports: the three captured packets, merged
var s = {}
for h: CAPS
    var p = E.parse(bytes(h))
    harness.ok(type(p) == "instance" || type(p) == "map", str(p))
    harness.eq([p["src"], p["set"], p["id"]], [0x02, 0xFE, 0x15])
    var m = E.report(p["pl"])
    harness.ok(m != nil, "a report decodes")
    for x: m.keys() s[x] = m[x] end
end
# test_delta3_max_plus.py's expected values
harness.eq(s["soc"], 99.0)
harness.eq(s["temp"], 22)
harness.eq(s["chg_min"], 12927)
harness.eq(s["dsg_min"], 8831)
harness.eq(s["max_chg"], 100)
harness.eq(s["min_dsg"], 0)
harness.eq(s["in_w"], 0.0)
harness.eq(s["out_w"], 0.0)
harness.eq((s["ac"] & 2) != 0, true, "flow_info_ac_out 14: on")
# and what pd335_sys_pb2 reads from them (the Python decode on the build box)
harness.eq([s["ac"], s["dc"], s["usb"]], [14, 4, 14])
harness.eq([s["ac_in_w"], s["ac_out_w"], s["pv1_w"], s["pv1_type"], s["pv2_type"], s["err"]],
           [0.0, 0.0, 0.0, 0, 0, 0])

# a report with a negative int32 (the cell temperature) and a float
var neg = bytes()
wire.put_tag(neg, 259, 0)
wire.put_varint(neg, -5)
wire.put_tag(neg, 262, 5)
neg.add(0, 4)
neg.setfloat(size(neg) - 4, 47.5)
var m = E.report(neg)
harness.eq(m["temp"], -5)
harness.eq(m["soc"], 47.5)
harness.eq(E.report(bytes("08")), nil, "a varint cut short")
harness.eq(E.report(bytes("0b")), nil, "wire type 3")

# ---- parse() refusals
var pk = E.packet(0x21, 0x35, 0x35, 0x89, bytes(), 3)
pk[4] = pk[4] ^ 1
harness.eq(E.parse(pk), "header CRC-8 wrong")
pk = E.packet(0x21, 0x35, 0x35, 0x89, bytes(), 3)
pk[-1] = pk[-1] ^ 1
harness.eq(E.parse(pk), "CRC-16 wrong")
harness.eq(E.parse(bytes("5a5a")), "not a packet (no AA)")

