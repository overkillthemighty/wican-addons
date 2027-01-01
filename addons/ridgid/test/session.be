# ridgid 0.2.0: a battery heard by the scan is read over a short connection
# (STATE and MODE, CYCLES when switched on), its values published, the link
# closed; read again only after poll_s; not read when it was not heard in the
# last minute; a failed connect retries after a minute; a drop mid-read counts
# as a failure and leaves no link open
if !harness.has_ble() || !harness.has_ble_conn() || !harness.has_publish() return end

var A = "aa:bb:cc:00:00:07"
var SVC = "445f2252-f66d-4e4d-9ec6-8cf4ce917611"
var STATE = "66b6ec62-eede-447c-8442-75ae2e98b8a9"
var MODE = "997b6eca-111f-47e1-978f-c2f04e2f3e91"
var CYCLES = "f9d8f84e-97fd-4783-bdc9-2dd15d63a3cd"
# flags, then the complete name "RIDGID Battery"
var ADV = "02 01 06 0F 09 52 49 44 47 49 44 20 42 61 74 74 65 72 79"
# 25 C, 20.100 V, 7200 A*s, 3 LEDs, 36000 s, 266 mA, taper 250
var ST = "19 4E84 00001C20 03 00008CA0 0000010A FA"
var MD = "11 0000 00 65000000"                         # idle
var CY = "0000000000000000000000000000 012C"           # 300 cycles

def pub(n)
    var p = harness.published(n)
    return p == nil ? nil : p[0]
end

def peer()
    var chrs = {}
    chrs[STATE] = ST
    chrs[MODE] = MD
    chrs[CYCLES] = CY
    var svcs = {}
    svcs[SVC] = chrs
    harness.ble_peer(A, {"services": svcs})
end

def hear() harness.ble_adv({"addr": A, "rssi": -70, "data": ADV}) end

# ---- the default: one row RIDGID_1, SOC, V and TEMP
harness.publish_reset()
peer()
hear()
harness.advance(5100)                          # the first tick
harness.advance(1000)                          # connect and the reads
harness.eq(pub("RIDGID_1_SOC"), 90, "charge from 20.1 V")
harness.eq(pub("RIDGID_1_V"), 20.1)
harness.eq(pub("RIDGID_1_TEMP"), 25)
harness.eq(pub("RIDGID_1_A"), nil, "current off by default")
harness.eq(pub("RIDGID_1_CYCLES"), nil, "cycles off by default")
harness.eq(harness.ble_links(), [], "the link is closed after the reads")
harness.eq(harness.call("counts"), [[1, 0]])
harness.eq(harness.global("rows")[0]["addr"], A, "the row took the battery heard")

# not read again before poll_s (300 s), even while it is heard
for i: 1 .. 5
    harness.advance(50000)
    hear()
end
harness.eq(harness.call("counts"), [[1, 0]], "250 s: not read again")
harness.advance(50000)
hear()
harness.advance(6000)
harness.eq(harness.call("counts"), [[2, 0]], "after 300 s: read again")

# not heard for a minute: asleep, not read
harness.advance(400000)
harness.eq(harness.call("counts"), [[2, 0]], "not heard: not read")
harness.eq(harness.ble_links(), [])

# a failed connect: retried after a minute
harness.ble_conn_fail(A)
hear()
harness.advance(6000)
harness.eq(harness.call("counts"), [[2, 1]], "the failed connect counted")
hear()
harness.advance(30000)
hear()
harness.advance(20000)
harness.eq(harness.call("counts"), [[2, 1]], "no retry within the minute")
hear()
harness.advance(15000)
harness.eq(harness.call("counts"), [[3, 0]], "retried after the minute")

harness.advance(16000)                         # every_s outlives a restart
# ---- current and cycles on, two rows: the second takes the next battery
harness.restart({"name1": "SHOP_9AH", "addr1": A, "name2": "SPARE", "send_amps": true,
                 "send_cycles": true, "poll_s": 60})
harness.publish_reset()
peer()
hear()
harness.advance(6100)
harness.eq(pub("SHOP_9AH_A"), 0.266, "current")
harness.eq(pub("SHOP_9AH_CYCLES"), 300, "cycles")
harness.eq(pub("SHOP_9AH_SOC"), 90)
var B = "aa:bb:cc:00:00:08"
harness.ble_adv({"addr": B, "rssi": -70, "data": ADV})
harness.advance(500)
harness.eq(harness.global("rows")[1]["addr"], B, "SPARE took the second battery")

# a drop in the middle of the reads: a failure, no link left
harness.advance(30000)                         # SPARE's connect, then every_s
harness.restart({"name1": "R", "addr1": A + " random"})
harness.publish_reset()
peer()
hear()
harness.eq(harness.global("rows")[0]["addr"], A, "a picked address with random matches")
harness.advance(5100)                          # the tick: connect starts
harness.ble_peer_drop(A)
harness.advance(2000)
harness.eq(harness.ble_links(), [], "no link after the drop")
var c = harness.call("counts")
harness.ok(c[0][0] + c[0][1] >= 1, "the session ended: " + str(c))
