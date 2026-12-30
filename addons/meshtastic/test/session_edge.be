# main.be: the session's edge cases, with a simulated radio on the USB port:
# a replay right after the clock becomes valid or steps, the handshake after a
# replug, a node reboot, lost bytes, a full hold queue, report ACK / NAK /
# retries / PKI refusal, and the busiest single call. Nodes and keys are made up.
import string
def rep(t, n) var o = "" for i: 1 .. n o += t end return o end

var ME = 0x22222222
var ALICE = 0x11111111
var KEY = bytes(rep("aa", 32))
var WANT_NO_NODES = 69420
var E0 = 1800000000                        # a made-up wall clock

# ---- the radio's side: FromRadio frames
def sub(b, field, inner)
    wire.put_tag(b, field, 2)
    wire.put_varint(b, size(inner))
    b .. inner
    return b
end
def framed(body)
    var f = bytes("94C3")
    f.add(size(body), -2)
    return f .. body
end
def my_info(node)
    var m = bytes() wire.put_tag(m, 1, 0) wire.put_varint(m, node)
    return framed(sub(bytes(), 3, m))
end
def config_complete(id)
    var b = bytes() wire.put_tag(b, 7, 0) wire.put_varint(b, id)
    return framed(b)
end
def rebooted()
    var b = bytes() wire.put_tag(b, 8, 0) wire.put_varint(b, 1)
    return framed(b)
end
var pkt_id = 1000
def packet(from, portnum, payload, request_id, pki, key)
    var d = bytes()
    wire.put_tag(d, 1, 0) wire.put_varint(d, portnum)
    sub(d, 2, payload)
    if request_id != nil wire.put_tag(d, 6, 5) wire.put_fixed32(d, request_id) end
    var p = bytes()
    wire.put_tag(p, 1, 5) wire.put_fixed32(p, from)
    wire.put_tag(p, 2, 5) wire.put_fixed32(p, ME)
    sub(p, 4, d)
    pkt_id += 1
    wire.put_tag(p, 6, 5) wire.put_fixed32(p, pkt_id)
    if key != nil sub(p, 16, key) end
    if pki wire.put_tag(p, 17, 0) wire.put_varint(p, 1) end
    return framed(sub(bytes(), 2, p))
end
def dm(from, text, pki, key) return packet(from, 1, bytes().fromstring(text), nil, pki, key) end
def routing(from, request_id, err)
    var r = bytes()
    if err != 0 wire.put_tag(r, 3, 0) wire.put_varint(r, err) end
    return packet(from, 5, r, request_id, false, nil)
end
def gap() harness.serial_feed(bytes(), {"gap": true}) end
def val(n) return harness.value("meshtastic." + n) end

# the packets written since the last call: [{to, id, portnum}]
def sent()
    var w = harness.serial_written()
    var out = []
    var i = 0
    while i + 4 <= size(w)
        var n = (w[i + 2] << 8) | w[i + 3]
        var body = w[i + 4 .. i + 4 + n - 1]
        i += 4 + n
        for e: wire.fields(body)
            if e[0] == 1 && e[1] == 2                       # ToRadio.packet
                var p = {"to": 0, "id": 0, "portnum": 0}
                for f: wire.fields(body, e[2][0], e[2][1])
                    if f[0] == 2 p["to"] = f[2] end
                    if f[0] == 6 p["id"] = f[2] end
                    if f[0] == 4 && f[1] == 2
                        for g: wire.fields(body, f[2][0], f[2][1])
                            if g[0] == 1 p["portnum"] = g[2] end
                            if g[0] == 2 && g[1] == 2 p["len"] = g[2][1] end
                        end
                    end
                end
                out.push(p)
            end
        end
    end
    return out
end

# attach the radio and take it to ready the way the device does: the quiet
# marker idle_ms after the open, want_config, the reply after a quiet line
def attach_ready(w)
    harness.serial_attach()
    harness.advance(100)
    harness.eq(size(harness.serial_written()), 0, w + ": nothing before the line is quiet")
    harness.advance(400)
    gap()
    harness.advance(10)
    var hs = harness.serial_written()
    harness.ok(size(hs) > 4, w + ": want_config at the quiet marker")
    harness.serial_feed(my_info(ME) .. config_complete(WANT_NO_NODES), {"gap": true})
    gap()
    harness.advance(1000)
    harness.eq(val("state"), "ready", w + ": ready about 1.5 s after the plug, not 10 s")
end

def start(extra, w)
    var s = {"enabled": true, "allow1": "alice !11111111 " + KEY.tohex()}
    for k: extra.keys() s[k] = extra[k] end
    harness.restart(s)
    harness.advance(1100)
    attach_ready(w)
    harness.clear()
end

# ---- replay in the second after the clock becomes valid (review finding 1)
harness.set_clock(E0, false)
start({}, "boot")
harness.set_clock(E0, true)                    # NTP lands; no tick has run since
harness.serial_feed(dm(ALICE, "LOCK " + str(E0 - 30), true, KEY), {"gap": true})
gap()                                          # the serial port runs before the timers
harness.advance(5)
harness.eq(size(harness.events("cmd")), 0, "a command from before the boot is not run")
var ev = harness.events("refused")
harness.eq(size(ev), 1, "it is refused")
if size(ev) > 0 harness.eq(ev[0]["values"]["reason"], "before_boot") end

# ---- ... and in the second after the clock steps
harness.advance(3000)
harness.set_clock(E0 + 3600, true)             # a 1 h step
harness.clear()
harness.serial_feed(dm(ALICE, "LOCK " + str(E0 + 3600 - 30), true, KEY), {"gap": true})
gap()
harness.advance(5)
harness.eq(size(harness.events("cmd")), 0, "a command from before the step is not run")
harness.advance(1000)
harness.expect_log("clock stepped")

# ---- a fresh command after the step still works
harness.advance(25000)
harness.clear()
var now = E0 + 3600 + 29
harness.serial_feed(dm(ALICE, "LOCK " + str(now), true, KEY), {"gap": true})
gap()
harness.advance(5)
harness.eq(size(harness.events("cmd")), 1, "a command after the step is run")

# ---- unplug and replug: back to ready without the 10 s retry (finding 2).
# The last thing before the unplug is a quiet marker, as on the device.
gap()
harness.serial_detach()
harness.advance(1100)
harness.eq(val("state"), "wait_port", "unplugged")
attach_ready("replug")

# ---- a node reboot voids a held DM; the new handshake starts at once
harness.clear()
harness.serial_feed(dm(ALICE, "status", true, KEY) .. rebooted(), {"gap": true})
harness.advance(5)
harness.ok(size(harness.serial_written()) > 4, "want_config right after the reboot frame")
gap()
harness.advance(1000)
harness.eq(size(harness.events("cmd")), 0, "the held DM of the old session is not run")
harness.eq(val("dms_lost"), "1", "voided by the reboot")
harness.eq(val("state"), "handshake")
harness.expect_log("node rebooted: new session")
harness.serial_feed(my_info(ME) .. config_complete(WANT_NO_NODES), {"gap": true})
gap()
harness.advance(1000)
harness.eq(val("state"), "ready", "ready again after the reboot")

# ---- lost bytes after a held DM: it is voided at the gap
harness.clear()
harness.advance(30000)
harness.serial_feed(dm(ALICE, "status", true, KEY), {"gap": true})
harness.serial_feed(bytes("00"), {"dropped": 7})
gap()
harness.advance(1000)
harness.eq(size(harness.events("cmd")), 0, "a DM before lost bytes is not run")
harness.eq(val("dms_lost"), "2", "voided by the lost bytes")
harness.eq(val("state"), "ready", "lost bytes do not end the session")

# ---- more than 4 DMs in one burst: 4 are held, the rest dropped and counted
harness.clear()
var burst = bytes()
for i: 1 .. 6 burst .. dm(0x33333330 + i, "status", true, bytes(rep("bb", 32))) end
harness.serial_feed(burst, {"gap": true})
gap()
harness.advance(1000)
harness.eq(val("strangers"), "4", "4 held and checked")
harness.eq(val("dms_lost"), "4", "2 dropped")

# ---- reports: the destination's ACK ends it
start({"report": "SOC/1", "report_to": "alice"}, "reports")
harness.set_value("autopid.SOC", 55, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
var s = sent()
harness.eq(size(s), 1, "one report sent")
harness.eq(s[0]["to"], ALICE)
harness.eq(s[0]["portnum"], 256)
var rid = s[0]["id"]
harness.serial_feed(routing(0x44444444, rid, 0), {"gap": true})     # not the destination
gap()
harness.advance(1000)
harness.eq(val("reports_acked"), "0", "an ACK from another node does not count")
harness.serial_feed(routing(ALICE, rid, 0), {"gap": true})
gap()
harness.advance(1000)
harness.eq(val("reports_acked"), "1", "the destination's ACK")
harness.advance(61000)
harness.eq(size(sent()), 0, "no retry after the ACK")

# ---- a NAK retries at the next tick, with a new id; retries run out
harness.clear()
harness.eq(harness.action("report"), "ok")
harness.advance(10)
rid = sent()[0]["id"]
harness.serial_feed(routing(ALICE, rid, 5), {"gap": true})          # MAX_RETRANSMIT
gap()
harness.advance(1000)
s = sent()
harness.eq(size(s), 1, "a retry after the NAK")
harness.ok(size(s) > 0 && s[0]["id"] != rid, "the retry has a new id")
harness.advance(61000 * 3)                     # no ACKs: 2 more retries, then failed
harness.eq(size(sent()), 2, "report_retries (3) retries in all")
harness.eq(val("reports_failed"), "1", "then it fails")
sent()

# ---- our own node refusing the PKI-only send: no retry storm
harness.clear()
harness.eq(harness.action("report"), "ok")
harness.advance(10)
rid = sent()[0]["id"]
harness.serial_feed(routing(ME, rid, 35), {"gap": true})            # PKI_UNKNOWN_PUBKEY
gap()
harness.advance(1000)
harness.eq(val("pki_refused"), "1", "the node's refusal")
harness.eq(val("reports_failed"), "2", "ends the report")
harness.advance(61000)
harness.eq(size(sent()), 0, "no retry after the refusal")
harness.expect_log("node refused a PKI-only send to !11111111")
# a refusal of an id we never sent is dropped
harness.serial_feed(routing(ME, 0x1234567, 35), {"gap": true})
gap()
harness.advance(1000)
harness.eq(val("pki_refused"), "1", "a refusal of an unknown id is not counted")

# ---- idle pacing (report_idle_s), and now: true skipping it
start({"report": "SOC/1", "report_to": "alice", "report_idle_s": 900,
       "report_active": "awake"}, "idle reports")
harness.set_value("autopid.SOC", 55, 2)         # "awake" never set: the car is idle
harness.eq(harness.action("report"), "ok")
harness.advance(10)
var first = sent()
harness.eq(size(first), 1, "the first report goes out")
harness.eq(harness.action("report"), "ok")
harness.advance(1100)
harness.eq(size(sent()), 0, "idle and not due: skipped")
harness.eq(harness.action("report", {"now": true}), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "now: true sends at once")
harness.set_value("autopid.awake", 1, 2)       # report_active is bare: autopid's
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "the car is on: no idle pacing")
harness.set_value("autopid.awake", 1, 400)     # older than 300 s
harness.eq(harness.action("report"), "ok")
harness.advance(1100)
harness.eq(size(sent()), 0, "a stale on value counts as idle")
# the car-on test (0.1.4): a power mode where 0 means off
start({"report": "SOC/1", "report_to": "alice", "report_idle_s": 900,
       "report_active": "PWR", "report_on_test": "not_equals",
       "report_on_value": "0"}, "car-on test")
harness.set_value("autopid.SOC", 55, 2)
harness.set_value("autopid.PWR", 0, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "the first report goes out")
harness.eq(harness.action("report"), "ok")
harness.advance(1100)
harness.eq(size(sent()), 0, "PWR 0 does not equal 0: false, so off and paced")
harness.set_value("autopid.PWR", 2, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "PWR 2: on, not paced")
start({"report": "SOC/1", "report_to": "alice", "report_idle_s": 900,
       "report_active": "PWR", "report_on_test": "equals",
       "report_on_value": "2"}, "equals 2")
harness.set_value("autopid.PWR", 3, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "the first report goes out")
harness.eq(harness.action("report"), "ok")
harness.advance(1100)
harness.eq(size(sent()), 0, "PWR 3 does not equal 2: off")
harness.set_value("autopid.PWR", 2, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "PWR 2 equals 2: on")
start({"report": "SOC/1", "report_to": "alice", "report_idle_s": 900,
       "report_active": "PWR", "report_on_value": "1.5"}, "above 1.5")
harness.set_value("autopid.PWR", 1.5, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "the first report goes out")
harness.eq(harness.action("report"), "ok")
harness.advance(1100)
harness.eq(size(sent()), 0, "1.5 is not above 1.5: off")
harness.set_value("autopid.PWR", 1.6, 2)
harness.eq(harness.action("report"), "ok")
harness.advance(10)
harness.eq(size(sent()), 1, "1.6 is above 1.5: on")

harness.clear_value("autopid.SOC")             # the report reads autopid.SOC
harness.eq(harness.action("report", {"now": true}), "ok")
harness.advance(10)
var bare = sent()
harness.ok(size(bare) == 1 && first[0]["len"] > bare[0]["len"],
           "SOC (autopid.SOC) is in the report")

# ---- the busiest call: a gap that releases 4 held timed commands, each the longest
# from alice, with 1 KB of new frames in the same USB packet
# the longest command the gate accepts: 47 characters of args, then the time
def long_cmd(t)
    var args = rep("x", 8)
    for k: 1 .. 4 args += " " + rep("x", 8) end
    args += " xx"                                 # 47
    return "LOCK " + args + " " + str(t)
end
var t0 = E0 + 7200
harness.set_clock(t0, true)                    # before the start: not a step
start({}, "cost")
harness.reset_max()                            # this section's calls only
var held = bytes()
for i: 1 .. 4 held .. dm(ALICE, long_cmd(t0 + i), true, KEY) end
harness.serial_feed(held, {"gap": true})
var more = bytes()
while size(more) < 1024 more .. dm(0x55555555, rep("y", 150), true, bytes(rep("cc", 32))) end
var before = harness.state()["call_us_max_since"]
harness.serial_feed(more[0 .. 1023], {"gap": true})
harness.advance(1000)
var most = harness.state()["call_us_max_since"]
harness.ok(most < 100000, "the busiest call: " + str(most) + " us (was " +
           str(before) + " before it)")
var why = ""
for e: harness.events("refused") why += " " + e["values"]["reason"] end
harness.eq(size(harness.events("cmd")), 4, "the 4 held commands took the whole path:" + why +
           " unproven=" + str(val("unproven")) + " lost=" + str(val("dms_lost")) + " state=" + str(val("state")))
harness.eq(val("faults"), "0", "no internal errors in this run")
harness.eq(val("desyncs"), "0", "no lost alignment in this run")

# ---- the receive queue: a burst is decoded a few frames a call (main.be drain())
var tq = E0 + 20000
harness.set_clock(tq, true)
start({}, "queue")
def filler(n) var b = bytes() for i: 1 .. n b .. my_info(ME) end return b end

# a DM behind 30 frames runs only once they are all decoded, at the gap after them
harness.serial_feed(filler(30) .. dm(ALICE, "LOCK " + str(tq + 1), true, KEY), {"gap": true})
gap()
harness.advance(5)
harness.eq(size(harness.events("cmd")), 0, "not yet: 31 frames take several calls")
harness.advance(1000)
harness.eq(size(harness.events("cmd")), 1, "run after the queue drained, at its gap")

# a loss told while the frames are still queued voids the DM before it
harness.clear()
var lost0 = int(val("dms_lost"))
harness.serial_feed(filler(30) .. dm(ALICE, "LOCK " + str(tq + 2), true, KEY), {"gap": true})
harness.serial_feed(bytes("00"), {"dropped": 3})
gap()
harness.advance(2000)                          # the values are published once a second
harness.eq(size(harness.events("cmd")), 0, "a DM before a queued loss is not run")
harness.eq(int(val("dms_lost")), lost0 + 1, "voided at the gap")

# more than 4 KB queued: the rest counts as dropped, and a DM in the burst is not run
harness.advance(1000)                          # the gap resynced the stream
harness.clear()
var big = filler(100)                          # about 1 KB a delivery
harness.serial_feed(big, {"gap": true})
harness.serial_feed(big .. dm(ALICE, "LOCK " + str(tq + 3), true, KEY), {})
for i: 1 .. 3 harness.serial_feed(big, {}) end
gap()
harness.advance(3000)
harness.eq(size(harness.events("cmd")), 0, "a DM in a burst past the queue's room is not run")
harness.ok(int(val("desyncs")) > 0, "the overflow counted as lost alignment")

# a loss right after a handled gap: the next gap still resyncs (review of the queue)
harness.advance(15000)
harness.clear()
gap()
harness.serial_feed(bytes(), {"dropped": 3})
harness.advance(5)
harness.serial_feed(dm(ALICE, "LOCK " + str(tq + 30), true, KEY), {"gap": true})
gap()
harness.advance(1000)
harness.eq(size(harness.events("cmd")), 1, "the burst after a loss and a gap is read")

# unplugged with frames still queued: they are dropped, not decoded later
harness.serial_detach()
harness.advance(1100)
attach_ready("queue replug")
harness.clear()
harness.serial_feed(filler(30) .. dm(ALICE, "LOCK " + str(tq + 4), true, KEY), {"gap": true})
harness.serial_detach()
harness.advance(1100)
harness.eq(size(harness.events("cmd")), 0, "a DM queued before an unplug is not run")
harness.eq(val("faults"), "0", "no internal errors in the queue cases")
