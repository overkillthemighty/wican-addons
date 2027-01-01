# ecoflow 0.1.0, a scripted Delta 3 Plus: the settings missing; a station that
# does not answer the first step; the whole login (its own secp160r1 key pair,
# the key info encrypted with the shared key, the auth status and the login
# checked against MD5(user id + serial)); the three captured reports (one of 336
# bytes, in two notifications) and the values they publish; commands refused
# while the setting is off; with it on, dc_out confirmed by the next report and
# usb_out that no report confirms (a trace is written); the trace action; and a
# wrong user id: the station refuses the login, trace.txt says why and holds
# neither the user id nor the login, and the next try waits 10 minutes.
#
# The station's session key is the reference's own value for its seed and
# srand (connection.py _gen_session_key, run on the build box), not the add-on's.
import string
if !harness.has_ble() || !harness.has_ble_conn() || !harness.has_publish() return end
if !harness.has_crypto() return end

var PR = harness.source("proto.be")
var E = PR[0]
var Reader = PR[1]
var A = "aa:bb:cc:00:00:51"
var UID = "1234567890123456789"
var SN = "P351ZZ0000000001"
var SEED = bytes("0307")
var SRAND = bytes("000102030405060708090a0b0c0d0e0f")
var SK = bytes("8bfeff50aa69d401252dced3c9297cf9")
# tests/eflib/test_delta3_max_plus.py, the three reports
var CAPS = [
    "aa13ff00ab0d4cb80400000002210101fe15444c64cc4d744c0c7ec44d4cdc4de04ed44d4cec4d4c844d4ca64b6c464a444d5c4d5444464a444d5c4f545e464a444e5c4d5444464a444e5c4f545ee4444cfe444b09382f6319180ff4444dac444cdc454cd4454cfc474dd4404cd44170ec414ce4414c96414cd4424dd9434c4c8a0ed1434c4c840e8c438cf44ebc43b308b443b328dc5c59d45c5aec5c54e45c56f95c4c4c8a0ef15c4c4c840eac5cb308a45cb328bc5c28b45c4cd45d4d845d4c9c5d4cd45a4ca4544cbc544ce4574cfc574cf4574cdc504c9450f45bac50ec4abc50b153d4514dec514ce4519cfc9d804ab470caccc844ce715c464a44b3b3b3b343464a44b3b3b3b343c4714cec174c3ae9",
    "aa133c017e0d4db80400000002210101fe15504d4d4d4d684d4d4d4d004d4d4d4d184d4d4d4d104d4d4d4d284d4d4d4d25433d4d3543cd4c43c54f49e04f4d4d4d4da54f41bd4f4bb54f41e04e4d4d4d4df84e4d4d4d4df8494d4d4d4da0494d4d4d4dbd494db5494dc54845dd4871e84b4d4d4d4d8f45414749454c5d454749454e5d5f8745414749454c5d454749454e5d5fb5454dcd4459c544298d4443854443b8444d4d4d4dcd5c59c55c17dd5c4ca55c4dbd5c4d805f4d4d3d8c8d5b41805b4d4d4d4d9d5b4c955b4dad5b4ca55b45bd5b71b55b43c85a4d4d4d4d87554d9d554d95554dad554dbd5441e5574cfd574df5574d8d574d80574d4d4d4dbd574c8d514da5517f8f715947495d4c555447495d4f5554474b454c5d4e556c87714747454d4d4d4d4d4d4d4d957143af715b47594d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4dd57043b5024c7b75",
    "aa13c200bb0d4eb80400000002210101fe15be4f4ea64d4ebe4d7cd64b4eee4b4ee64b4efe4b4ef64b4e8c4b5e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e7e864b4e9e4bd3cece56944b5c445e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4e4eae494ebc464e9e424ec643ee48de404ebe40f6599e544f965417ae544ab6544ccc5569446bceced6d84aceceeed84a4ef9f64c8ef64ce6f84c4e4e4e4e4e4eb4d7b629deec8ade4f4f4ec4555e0a7d0b7f1a0b1d1a7f7c7d7a7b787976de55d3cece56d6554eee554c9e52ae5c9b6b4e4e4e4ec6014ed62e4febd6"]

var dev = {}                            # the station's side: the IV of this session

def pub(n)
    var p = harness.published(n)
    return p == nil ? nil : p[0]
end

def logged(text)
    for l: harness.logs()
        if string.find(l, text) >= 0 return true end
    end
    return false
end

def peer()
    harness.ble_peer(A, {"services": {"0001": {"0002": "00", "0003": "00"},
                                      "180A": {"2A29": "4546"}},
                         "notify": ["0003"]})
end

def settings(extra)
    var s = {"addr": "AA:BB:CC:00:00:51", "serial": SN, "user_id": UID, "commands": false}
    for k: extra.keys() s[k] = extra[k] end
    return s
end

def written()
    var t = harness.global("tx_frames")
    return size(t) > 0 ? t[size(t) - 1] : nil
end
def n_written() return size(harness.global("tx_frames")) end

# the station reads one frame the add-on wrote
def unframe(f)
    var g = Reader().feed(f)
    harness.eq(size(g), 1, "one frame written: " + str(f))
    return g[0]
end

# the station sends a frame, in notifications of 244 bytes (an MTU of 247)
def notify(f)
    var i = 0
    while i < size(f)
        var n = size(f) - i > 244 ? 244 : size(f) - i
        harness.eq(harness.ble_notify(A, "0001", "0003", f[i .. i + n - 1]), true, "notify")
        harness.advance(20)
        i += n
    end
    harness.advance(50)
end

def dev_frame(inner) return E.frame(1, crypto.aes_cbc_encrypt(SK, dev["iv"], inner)) end
def dev_pkt(src, dst, cs, ci, pl, ver) return dev_frame(E.packet(src, dst, cs, ci, pl, ver)) end

# the station decrypts the add-on's packets: [the packet, its plain bytes], the
# last one that is not the 5 s station report request
def dev_all()
    var o = []
    for f: harness.global("tx_frames")
        var g = Reader().feed(f)
        if size(g) == 1 && g[0][0] == 1
            var plain = crypto.aes_cbc_decrypt(SK, dev["iv"], g[0][1])
            if plain != nil o.push([E.parse(plain), plain]) end
        end
    end
    return o
end
def is_poll(p) return p[0]["dst"] == 0x03 && p[0]["set"] == 0x03 && p[0]["id"] == 0x2F end
def dev_read()
    var a = dev_all()
    var i = size(a) - 1
    while i >= 0 && is_poll(a[i]) i -= 1 end
    harness.ok(i >= 0, "a packet written")
    return a[i]
end
def polls()
    var n = 0
    for p: dev_all() if is_poll(p) n += 1 end end
    return n
end

# the whole login; uid_ok: whether the station finds the login right
def login(uid_ok)
    harness.advance(1100)                       # the tick connects; services; pubkey
    harness.eq(harness.value("ecoflow.link"), "up")
    harness.eq(harness.value("ecoflow.stage"), "pubkey")
    var g = unframe(written())
    harness.eq(g[0], 0, "a handshake frame")
    harness.eq(g[1][0 .. 1], bytes("0100"))
    harness.eq(size(g[1]), 42, "01 00 and 40 bytes of key")
    var kp = crypto.ecdh_keypair("secp160r1")
    var s = crypto.ecdh_shared("secp160r1", kp["priv"], g[1][2 ..])
    var key = s[0 .. 15]
    dev["iv"] = crypto.md5(s)
    notify(E.frame(0, bytes("010000") + kp["pub"]))   # status 0, curve 0 (40 bytes)
    harness.eq(harness.value("ecoflow.stage"), "keyinfo")
    harness.eq(unframe(written()), [0, bytes("02")])
    notify(E.frame(0, bytes("02") + crypto.aes_cbc_encrypt(key, dev["iv"], SRAND + SEED)))
    harness.eq(harness.value("ecoflow.stage"), "status")
    var p = dev_read()
    harness.eq(p[1], E.packet(0x21, 0x35, 0x35, 0x89, bytes(), 3), "the auth status request")
    notify(dev_pkt(0x35, 0x21, 0x35, 0x89, bytes("00"), 3))
    harness.eq(harness.value("ecoflow.stage"), "auth")
    p = dev_read()[0]
    harness.eq([p["src"], p["dst"], p["set"], p["id"]], [0x21, 0x35, 0x35, 0x86])
    var good = p["pl"] == bytes().fromstring(crypto.md5(UID + SN).tohex())
    harness.eq(good, uid_ok, "the login is MD5(user id + serial), upper-case hex")
    notify(dev_pkt(0x35, 0x21, 0x35, 0x86, bytes(good ? "00" : "06"), 3))
end

var st0 = harness.state()
print(string.format("ecoflow: after start used %d peak %d", st0["psram_used"], st0["psram_peak"]))

# ---- nothing set up: it only says so
harness.eq(harness.value("ecoflow.link"), "not set up")
harness.ok(logged("setup missing: enter the station's Bluetooth address (press Find device in the settings), then restart the add-on"), str(harness.logs()))
harness.advance(5000)
harness.eq(harness.ble_links(), [])
harness.restart({"addr": "AA:BB:CC:00:00:51 random", "serial": SN})   # as Find device writes it
harness.ok(logged("setup missing: enter your EcoFlow user id, then restart the add-on"), str(harness.logs()))

# ---- a station that does not answer the first step
peer()
harness.restart(settings({}))
harness.clear()
harness.advance(1100)
harness.eq(harness.value("ecoflow.stage"), "pubkey")
harness.advance(12100)
harness.ok(logged("the login failed at pubkey: no answer in 10 s: close the EcoFlow app, and check that the station is on and in range"), str(harness.logs()))
harness.ok(logged("written to trace.txt (the login failed)"), str(harness.logs()))
harness.eq(harness.value("ecoflow.link"), "down")
harness.eq(harness.ble_links(), [])

# ---- the login, then the reports
peer()
harness.restart(settings({}))
harness.publish_reset()
harness.clear()
login(true)
harness.eq(harness.value("ecoflow.stage"), "ok")
harness.ok(logged("logged in (the station accepted the login)"), str(harness.logs()))
for h: CAPS notify(dev_frame(bytes(h))) end
harness.advance(3100)
harness.eq(pub("ecoflow_soc"), 99.0)
harness.eq(harness.published("ecoflow_soc")[1], "%")
harness.eq(pub("ecoflow_in_w"), 0.0)
harness.eq(pub("ecoflow_out_w"), 0.0)
harness.eq(pub("ecoflow_ac_in_w"), 0.0)
harness.eq(pub("ecoflow_solar_w"), 0.0)
harness.eq(pub("ecoflow_ac_on"), 1, "flow_info_ac_out 14")
harness.eq(pub("ecoflow_dc_on"), 0, "flow_info_12v 4")
harness.eq(pub("ecoflow_usb_on"), 1, "flow_info_qcusb1 14")
harness.eq(pub("ecoflow_chg_min"), 12927)
harness.eq(pub("ecoflow_dsg_min"), 8831)
harness.eq(pub("ecoflow_temp"), 22)
harness.eq(harness.published("ecoflow_temp")[1], "°C")
harness.eq(harness.value("ecoflow.last"), "99 %, in 0 W, out 0 W, ac on, dc off, usb on")
harness.eq(harness.global("counts")["reports"], 3)
harness.eq(harness.global("counts")["undecodable"], 0)

# ---- streams (firmware 1936): a report in two back-to-back notifications, both
# waiting before the add-on runs, is read whole
def halves(f) return [f[0 .. 243], f[244 ..]] end
def queue(b) harness.eq(harness.ble_notify(A, "0001", "0003", b, true), true, "queued") end
var big = dev_frame(bytes(CAPS[1]))
harness.eq(size(big), 360, "two notifications (244 and 116)")
var r0 = harness.global("counts")["reports"]
for h: halves(big) queue(h) end
harness.advance(100)
harness.eq(harness.global("counts")["reports"], r0 + 1, "decoded from a burst")
harness.eq(harness.global("counts")["gaps"], 0)

# a gap: the first half of a report is read, then nine wait (the queue holds
# eight): its second half is dropped, the next one says gap, the half-built
# frame is thrown away, and the four reports after it are read with no junk
var j0 = harness.global("counts")["junk"]
r0 = harness.global("counts")["reports"]
var hs = halves(big)
queue(hs[0])
harness.advance(100)
queue(hs[1])                                    # the oldest: dropped
for i: 1 .. 4 for h: halves(big) queue(h) end end
harness.advance(200)
harness.eq(harness.global("counts")["gaps"], 1)
harness.eq(harness.global("counts")["reports"], r0 + 4)
harness.eq(harness.global("counts")["junk"], j0, "nothing skipped: the half frame was dropped whole")
harness.ok(string.find(str(harness.global("ring")), "notifications were dropped; 244 bytes") >= 0)

# solar on the second input (type 2), and a report the station sends again later
var pl = bytes()
wire.put_tag(pl, 422, 0)
wire.put_varint(pl, 2)
wire.put_tag(pl, 70, 5)
pl.add(0, 4)
pl.setfloat(size(pl) - 4, 123.46)
notify(dev_pkt(0x02, 0x21, 0xFE, 0x15, pl, 0x13))
harness.advance(3100)
harness.eq(pub("ecoflow_solar_w"), 123.5)

# the station report every 5 s (written without response) and its answer: the
# pack's voltage and current (tests/eflib/test_delta3_plus.py's payload)
harness.ok(polls() >= 1, "the station report asked for")
var STATION = "aa0384003c0d00000000000003210101032f008400000000000000000000000000000000004f0002" +
    "000000000000000000000000000000000000000000000000000000000000000000006157da0000ea" +
    "feffff00000000000000000000000000000000000000000000000000000000000000000000000000" +
    "000000000000000000000000000000000000000000000000000000000000db0d"
notify(dev_frame(bytes(STATION)))
harness.advance(31000)
harness.eq(pub("ecoflow_batt_v"), 55.895)
harness.eq(harness.published("ecoflow_batt_v")[1], "V")
harness.eq(harness.global("st")["batt_a"], -0.278, "the current: in the state and the trace only")

# the time request: the clock is not set, so nothing is sent; then it is set
harness.set_clock(0, false)
notify(dev_pkt(0x35, 0x21, 0x01, 0x52, bytes(), 3))
harness.advance(100)
harness.eq(harness.global("counts")["time_asks"], 1)
harness.ok(string.find(str(harness.global("ring")), "clock is not set, not answered") >= 0)
harness.advance(30000)
harness.set_clock(1767225600, true)
notify(dev_pkt(0x35, 0x21, 0x01, 0x52, bytes(), 3))
harness.advance(300)
var times = []
for p: dev_all()
    if p[0]["set"] == 0x01 times.push(string.tolower(p[1].tohex())) end
end
harness.eq(size(times), 3, "the UTC sync, the time and zone, the check")
harness.eq(times, ["aa130600020d000000000000210b010101550880f2d6ca064c39",
                   "aa030600a00d00000000000021350101015200b9556900008439",
                   "aa030600a00d00000000000021350101015300b95569000094f9"], "the reference's three packets")
notify(dev_pkt(0x35, 0x21, 0x01, 0x52, bytes(), 3))
harness.advance(300)
var t2 = 0
for p: dev_all() if p[0]["set"] == 0x01 t2 += 1 end end
harness.ok(t2 <= 3, "not again within 30 s")

# a frame that does not decrypt to a packet: noted, not fatal
notify(E.frame(1, crypto.aes_cbc_encrypt(SK, dev["iv"], bytes("0102030405060708"))))
harness.eq(harness.global("counts")["undecodable"], 1)
harness.eq(harness.value("ecoflow.link"), "up")

# values are sent again every 30 s while nothing changes
harness.publish_reset()
harness.advance(31000)
harness.eq(pub("ecoflow_soc"), 99.0, "sent again")

# ---- commands while the setting is off: refused, nothing written
var n = n_written()
harness.eq(harness.action("dc_out", {"on": true}), "ok")
harness.advance(100)
harness.ok(logged("dc_out refused: turn on Allow commands, then restart the add-on"), str(harness.logs()))
harness.eq(n_written(), n, "nothing written")

# the trace action works with commands off
harness.action("trace")
harness.advance(100)
harness.ok(logged("written to trace.txt (asked for)"), str(harness.logs()))

# ---- commands on
peer()
harness.restart(settings({"commands": true, "utc_offset_min": 330}))
harness.clear()
harness.publish_reset()
login(true)
harness.action("ac_out", {"on": "maybe"})
harness.advance(100)
harness.ok(logged('ac_out refused: the action needs {"on": true} or {"on": false}'))

# the zone of utc_offset_min 330 (+5.5 h) goes as 5 and 50, as the reference writes it
notify(dev_pkt(0x35, 0x21, 0x01, 0x52, bytes(), 3))
harness.advance(300)
var z = nil
for q: dev_all()
    if q[0]["id"] == 0x52 z = q[0]["pl"] end
end
harness.eq(z != nil ? z[4 ..] : nil, bytes("0532"))

# dc_out on: the packet the reference writes, then a report says the 12 V is on
harness.eq(harness.action("dc_out", {"on": "on"}), "ok")
harness.advance(100)
harness.ok(logged("dc_out: on"), str(harness.logs()))
var p = dev_read()
harness.eq(string.tolower(p[1].tohex()), "aa130300430d00000000000020020101fe1190010130c9",
           "Packet(0x20, 0x02, 0xFE, 0x11, ConfigWrite(cfg_dc_12v_out_open=True), 1, 1, 0x13)")
harness.action("usb_out", {"on": false})
harness.advance(100)
harness.ok(logged("usb_out refused: wait for the previous command (dc_out) to finish"))
pl = bytes()
wire.put_tag(pl, 33, 0)
wire.put_varint(pl, 2)
notify(dev_pkt(0x02, 0x21, 0xFE, 0x15, pl, 0x13))
harness.ok(logged("dc_out: took (the next report says so)"), str(harness.logs()))
harness.advance(3100)
harness.eq(pub("ecoflow_dc_on"), 1)

# usb_out off: no report names the USB outputs in 15 s: did not take, traced
harness.action("usb_out", {"on": false})
harness.advance(100)
p = dev_read()
harness.eq(string.tolower(p[1].tohex()), "aa130300430d00000000000020020101fe1198010070cb")
harness.advance(16100)
harness.ok(logged("usb_out: did not take (no report said so in 15 s)"), str(harness.logs()))
harness.ok(logged("written to trace.txt (a command did not take)"), str(harness.logs()))
var t = harness.call("read_trace")
harness.ok(string.find(t, "ecoflow 0.1.0 trace") == 0, t[0 .. 200])
harness.ok(string.find(t, "02>21 FE:15 880202") > 0, "the dc report in the ring")
harness.ok(string.find(t, "20>02 FE:11 usb_out 980100") > 0, "the usb command in the ring")
harness.ok(string.find(t, "session key: 16 bytes (not shown)") > 0)
harness.ok(string.find(t, "EcoFlow user id set") > 0)
harness.ok(string.find(t, UID) < 0, "no user id in the trace")
var tok = crypto.md5(UID + SN).tohex()
harness.ok(string.find(t, tok) < 0 && string.find(t, string.tolower(tok)) < 0, "no login")
harness.ok(string.find(string.tolower(t), string.tolower(SK.tohex())) < 0, "no session key")

# ---- memory: a full ring of the largest report (80 of 316 bytes), then a trace
for i: 1 .. 80 notify(dev_frame(bytes(CAPS[1]))) end
harness.eq(size(harness.global("ring")), 80)
harness.action("trace")
harness.advance(100)
harness.ok(logged("80 frames written to trace.txt (asked for)"), str(harness.logs()))
t = harness.call("read_trace")
harness.ok(size(t) == 16384, "the first 16 KB read back")
var full = harness.state()
print(string.format("ecoflow: full ring and a trace: used %d peak %d, longest call %d us",
                    full["psram_used"], full["psram_peak"], full["call_us_max"]))

# ---- a wrong user id: refused, traced, the next try in 10 minutes
peer()
harness.restart(settings({"user_id": "4242424242424242"}))
harness.clear()
login(false)
harness.ok(logged("the login failed at auth: wrong EcoFlow user id or serial number (WrongKey)"),
           str(harness.logs()))
harness.ok(logged("the add-on tries again in 10 minutes"))
harness.ok(logged("written to trace.txt (the login failed)"), str(harness.logs()))
harness.eq(harness.value("ecoflow.stage"), "failed")
t = harness.call("read_trace")
harness.ok(string.find(t, "last error: auth: wrong EcoFlow user id or serial number") > 0, t[0 .. 300])
harness.ok(string.find(t, "4242424242424242") < 0, "no user id in the trace")
tok = crypto.md5("4242424242424242" + SN).tohex()
harness.ok(string.find(t, tok) < 0 && string.find(t, string.tolower(tok)) < 0, "no login")
for l: harness.logs() harness.ok(string.find(l, "4242424242424242") < 0, "no user id logged") end
harness.advance(60000)
harness.eq(harness.ble_links(), [], "no new try within a minute")
harness.advance(541000)
harness.eq(harness.value("ecoflow.stage"), "pubkey", "tried again after 10 minutes")

var st1 = harness.state()
print(string.format("ecoflow: at the end used %d peak %d, longest call %d us", st1["psram_used"],
                    st1["psram_peak"], st1["call_us_max"]))
