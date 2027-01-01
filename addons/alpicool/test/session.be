# alpicool 0.1.0, a scripted fridge: no address, nothing happens; connect,
# bind, the status (in two notifications) and its values; commands refused
# while the setting is off; with it on, set_temp and its read-back, a
# temperature clamped to the fridge's range, a power command the fridge does
# not take (a trace is written), a SET of a dual zone fridge in two chunks
# 150 ms apart, a link that drops in the middle of a command and comes back,
# a bind with no answer, and the trace action.
import string
if !harness.has_ble() || !harness.has_ble_conn() || !harness.has_publish() return end

var DR = harness.source("decode.be")
var D = DR[0]
var A = "aa:bb:cc:00:00:40"
var SVC = "1234"
var NOTIFY = "1236"
# on, max, -15 set, -20..20, -13 now, 100 %, 12.3 V (BM capture)
var P1 = "00010000F114EC02000000000000F3640C03"

def status(p) return D.frame(1, bytes(p)).tohex() end
def with_byte(p, i, v)
    var b = bytes(p)
    b[i] = v & 0xFF
    return b.tohex()
end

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

def tx() return harness.call("ring_hex", "tx") end
def last_tx()
    var t = tx()
    return size(t) > 0 ? t[size(t) - 1] : nil
end

def peer()
    harness.ble_peer(A, {"services": {"1234": {"1235": "00", "1236": "00"}},
                         "notify": ["1236"]})
end

def say(hex) harness.eq(harness.ble_notify(A, SVC, NOTIFY, hex), true, "notify " + hex) end

var st0 = harness.state()
print(string.format("alpicool: after start used %d peak %d, main call %d us", st0["psram_used"],
                    st0["psram_peak"], st0["call_us_max"]))
harness.reset_max()
# ---- no address: it only says so
harness.eq(harness.value("alpicool.link"), "no address", str(harness.logs()) + str(harness.warnings()) + str(harness.values()))
harness.ok(logged("no fridge picked. Use Find device in the settings"), str(harness.logs()))
harness.advance(5000)
harness.eq(harness.ble_links(), [])
# an address with its type, as Find device writes it, is taken
harness.clear()
harness.restart({"addr": "AA:BB:CC:00:00:41 random"})
harness.ok(harness.value("alpicool.link") != "no address", str(harness.logs()))
harness.ok(!logged("no fridge picked"), str(harness.logs()))

# ---- connect and bind; the status arrives as 20 + 4 bytes
peer()
harness.restart({"addr": "AA:BB:CC:00:00:40"})
harness.publish_reset()
harness.advance(1200)                          # the first tick: connect
harness.eq(harness.value("alpicool.link"), "up")
harness.eq(tx(), ["FEFE030001FF"], "bind first")
say("FEFE0400010201")                          # the button was pressed
harness.advance(1100)
harness.ok(logged("alpicool: bound"))
harness.eq(last_tx(), "FEFE03010200", "then the status query")
var s1 = bytes(status(P1))
say(s1[0 .. 19].tohex())
harness.advance(50)
harness.eq(pub("fridge_left_temp"), nil, "20 bytes: not yet a frame")
say(s1[20 ..].tohex())
harness.advance(50)
harness.eq(pub("fridge_left_temp"), -13)
harness.eq(harness.published("fridge_left_temp")[1], "°C")
harness.eq(pub("fridge_left_set"), -15)
harness.eq(pub("fridge_on"), 1)
harness.eq(pub("fridge_eco"), 0)
harness.eq(pub("fridge_locked"), 0)
harness.eq(pub("fridge_saver"), 0)
harness.eq(pub("fridge_battery_v"), 12.3)
harness.eq(pub("fridge_battery_pct"), 100)
harness.eq(pub("fridge_unit"), 0)
harness.eq(pub("fridge_right_temp"), nil, "one zone")
harness.eq(pub("fridge_run_status"), nil, "a short status has none")
harness.eq(harness.value("alpicool.last"), "on -13°C set -15, 12.3 V")

# polled again after poll_s (30 s), not before
var n = size(tx())
harness.advance(25000)
harness.eq(size(tx()), n, "25 s: no query")
harness.advance(6000)
harness.eq(size(tx()), n + 1, "30 s: the next query")
say(status(P1))
harness.advance(100)

# ---- commands while the setting is off: refused, nothing written
n = size(tx())
harness.eq(harness.action("set_temp", {"temp": -18}), "ok")
harness.advance(1100)
harness.ok(logged("set_temp refused: commands are off"), str(harness.logs()))
harness.eq(size(tx()), n, "nothing written")
harness.action("power", {"on": false})
harness.advance(100)
harness.ok(logged("power refused: commands are off"))

# ---- commands on, no bind: the query comes at once
harness.advance(16000)
peer()
harness.restart({"addr": A, "commands": true, "bind": false})
harness.publish_reset()
harness.clear()
harness.advance(1200)
harness.eq(tx(), ["FEFE03010200"], "no bind, the query at once")
say(status(P1))
harness.advance(100)
harness.eq(pub("fridge_left_set"), -15)

# set_temp left -18 ("-18" as a rule's template sends it); read back
harness.eq(harness.action("set_temp", {"zone": "left", "temp": "-18"}), "ok")
harness.advance(100)
harness.ok(logged("set_temp: left to -18°C"), str(harness.logs()))
harness.eq(last_tx(), "FEFE0405EE02F3", "the NE vector for -18")
say("FEFE0405EE02F3")                          # the echo
harness.advance(1100)
harness.eq(last_tx(), "FEFE03010200", "the read-back query")
say(status(with_byte(P1, 4, -18)))
harness.advance(100)
harness.ok(logged("set_temp: the fridge took it"), str(harness.logs()))
harness.advance(2000)
harness.eq(pub("fridge_left_set"), -18)

# clamped to the fridge's range (-20..20)
harness.action("set_temp", {"temp": -40})
harness.advance(100)
harness.ok(logged("left to -20°C (asked -40, the fridge allows -20 to 20)"),
           str(harness.logs()))
harness.eq(last_tx(), "FEFE0405EC02F1", "the BM vector for -20")
harness.advance(1100)
say(status(with_byte(P1, 4, -20)))
harness.advance(100)

# bad arguments: refused before anything is sent
n = size(tx())
harness.action("set_temp", {"zone": "middle", "temp": 3})
harness.action("set_temp", {"temp": "cold"})
harness.action("set_temp", {"zone": "right", "temp": 3})
harness.action("power", {})
harness.action("mode", {})
harness.action("mode", {"saver": "max"})
harness.advance(100)
harness.ok(logged("set_temp refused: zone is left or right"))
harness.ok(logged("set_temp refused: give temp: a whole number"))
harness.ok(logged("set_temp refused: this fridge has one zone"))
harness.ok(logged("power refused: give on: true or false"))
harness.ok(logged("mode refused: give eco, lock or saver"))
harness.ok(logged("mode refused: saver is low, mid or high"))
harness.eq(size(tx()), n, "nothing written")

# power off, but the fridge stays on: "did not take", a trace is written
harness.clear()
var p_now = with_byte(P1, 4, -20)
harness.action("power", {"on": "off"})
harness.advance(100)
var want = D.set_all(bytes(p_now), {"on": false}).tohex()
harness.eq(last_tx(), want, "the SET with power off")
harness.eq(size(bytes(want)), 20, "one write")
harness.advance(1100)
say(status(p_now))
harness.advance(100)
harness.ok(logged("power: the fridge did not take it"), str(harness.logs()))
harness.ok(logged("frames written to trace.txt (a command did not take)"),
           str(harness.logs()))

# mode: eco and battery protection high in one SET; the SET answer carries
# the new status, the read-back confirms it
harness.clear()
harness.action("mode", {"eco": true, "saver": "high"})
harness.advance(100)
want = D.set_all(bytes(p_now), {"eco": true, "saver": 2})
harness.eq(last_tx(), want.tohex())
var p_eco = with_byte(with_byte(p_now, 2, 1), 3, 2)
say(want.tohex() + D.frame(2, bytes(p_eco)).tohex())   # echo and status together
harness.advance(1100)
say(status(p_eco))
harness.advance(100)
harness.ok(logged("mode: eco, battery protection high"), str(harness.logs()))
harness.ok(logged("mode: the fridge took it"), str(harness.logs()))
harness.advance(2000)
harness.eq(pub("fridge_eco"), 1)
harness.eq(pub("fridge_saver"), 2)

# a second command while one waits is refused
harness.clear()
harness.action("power", {"on": true})
harness.action("power", {"on": false})
harness.advance(100)
harness.ok(logged("power refused: the last command (power) is not done"),
           str(harness.logs()))
harness.advance(1100)
say(status(p_eco))
harness.advance(100)
harness.ok(logged("power: the fridge took it"))

# ---- the link drops in the middle of a command, and comes back
harness.clear()
harness.action("set_temp", {"temp": 4})
harness.advance(100)
harness.eq(last_tx(), D.set_target("left", 4).tohex())
harness.eq(harness.ble_peer_drop(A), true)
harness.advance(100)
harness.ok(logged("set_temp: the link ended before the fridge confirmed it"),
           str(harness.logs()))
harness.eq(harness.value("alpicool.link"), "down")
harness.advance(5000)
harness.eq(harness.value("alpicool.link"), "down", "the pause after a drop")
harness.advance(6000)
harness.eq(harness.value("alpicool.link"), "up", "connected again after 10 s")
say(status(p_eco))
harness.advance(100)

# no status three times in a row: connected again
harness.clear()
for i: 1 .. 4
    harness.advance(31000)
end
harness.ok(logged("no status 3 times, connecting again"),
           str([harness.global("tx"), harness.global("cmd"), harness.global("wait_until"),
                harness.global("next_poll"), harness.global("link"), harness.millis(),
                harness.state()["state"], harness.warnings()]))

# ---- a dual zone fridge: right zone commands; its SET goes in two chunks
var PD = P1 + "0400000100000000" + "0601"         # right: set 4, now 6, run 1
harness.advance(16000)
peer()
harness.restart({"addr": A, "commands": true, "bind": false})
harness.publish_reset()
harness.clear()
harness.advance(1200)
say(status(PD))
harness.advance(2100)
harness.eq(pub("fridge_right_temp"), 6)
harness.eq(pub("fridge_right_set"), 4)
harness.eq(pub("fridge_run_status"), 1)
harness.action("set_temp", {"zone": "right", "temp": 2})
harness.advance(100)
harness.eq(last_tx(), D.set_target("right", 2).tohex(), "command 6")
harness.eq(last_tx(), "FEFE0406020208")
harness.advance(1100)
say(status(with_byte(PD, 18, 2)))
harness.advance(100)
harness.ok(logged("set_temp: the fridge took it"), str(harness.logs()))
harness.action("power", {"on": false})
harness.advance(400)
var full = D.set_all(bytes(with_byte(PD, 18, 2)), {"on": false})
var ring = harness.global("ring")
var a = string.split(ring[size(ring) - 2], " ")
var b = string.split(ring[size(ring) - 1], " ")
a[0] = int(a[0])
b[0] = int(b[0])
harness.eq(a[2], full[0 .. 19].tohex(), "first chunk: 20 bytes")
harness.eq(b[2], full[20 ..].tohex(), "second chunk: the rest")
harness.ok(b[0] - a[0] >= 150, "150 ms apart: " + str(b[0] - a[0]))

# ---- bind with no answer: goes on after 5 s
harness.advance(16000)
peer()
harness.restart({"addr": A})
harness.clear()
harness.advance(1200)
harness.eq(tx(), ["FEFE030001FF"])
harness.advance(4000)
harness.eq(size(tx()), 1, "waiting for the bind answer")
harness.advance(2000)
harness.ok(logged("no answer to bind in 5 s, going on without it"), str(harness.logs()))
harness.eq(last_tx(), "FEFE03010200")

# ---- the trace action (not a command: works with commands off)
harness.action("trace")
harness.advance(100)
harness.ok(logged("frames written to trace.txt (asked for)"), str(harness.logs()))

var stt = harness.state()
print(string.format("alpicool: psram used %d peak %d of %d, longest call %d us, since start %d us",
                  stt["psram_used"], stt["psram_peak"], stt["psram_cap"], stt["call_us_max"],
                  stt["call_us_max_since"]))
