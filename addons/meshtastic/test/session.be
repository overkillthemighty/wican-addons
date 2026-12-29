# main.be: the radio session end to end, with a simulated radio on the USB
# port. Node numbers and keys are made up.
import string
def rep(t, n) var o = "" for i: 1 .. n o += t end return o end

var ME = 0x22222222                    # our radio
var ALICE = 0x11111111                 # the allowed sender
var STRANGER = 0x33333333
var KEY = bytes(rep("aa", 32))             # alice's (made-up) public key
var WANT_NO_NODES = 69420

# ---- a FromRadio encoder (the radio's side)
def sub(b, field, inner)
    wire.put_tag(b, field, 2)
    wire.put_varint(b, size(inner))
    b .. inner
    return b
end
def framed(body)
    var f = bytes("94C3")
    f.add(size(body), -2)              # big endian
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
def dm(from, text, pki, key)
    var d = bytes()
    wire.put_tag(d, 1, 0) wire.put_varint(d, 1)                 # TEXT_MESSAGE_APP
    sub(d, 2, bytes().fromstring(text))
    var p = bytes()
    wire.put_tag(p, 1, 5) wire.put_fixed32(p, from)
    wire.put_tag(p, 2, 5) wire.put_fixed32(p, ME)
    sub(p, 4, d)
    wire.put_tag(p, 6, 5) wire.put_fixed32(p, ((from ^ size(text)) + harness.millis()) & 0xFFFFFFFF)
    if key != nil sub(p, 16, key) end
    if pki wire.put_tag(p, 17, 0) wire.put_varint(p, 1) end
    return framed(sub(bytes(), 2, p))
end
def gap() harness.serial_feed(bytes(), {"gap": true}) end
# what was written, its printable bytes only (a frame has zero bytes)
def written()
    var b = harness.serial_written()
    var o = ""
    for i: 0 .. size(b) - 1
        if b[i] >= 0x20 && b[i] < 0x7F o += string.char(b[i]) end
    end
    return o
end
def has(s, part) return string.find(s, part) >= 0 end

# ---- disabled by default: no port taken
harness.eq(harness.serial_owner(), nil, "off by default: the port is not taken")
harness.expect_log("disabled by settings")

harness.restart({"enabled": true, "allow1": "alice !11111111 " + KEY.tohex(),
                 "open_cmds": "STATUS"})
harness.expect_log("started (1 allowed sender(s), PKI required, window 180 s)")
harness.advance(1100)
harness.reset_max()                     # callbacks from here: the main file has run
harness.eq(harness.value("meshtastic.state"), "wait_port", "no radio yet")
harness.eq(harness.status("meshtastic"), false)

# ---- the radio is plugged in: the handshake
harness.serial_attach()
harness.advance(100)
harness.eq(harness.serial_owner(), "addon:meshtastic", "the port is the add-on's")
harness.eq(size(harness.serial_written()), 0, "want_config waits for a quiet line")
# the firmware's quiet marker, idle_ms (500) after the open with no bytes
harness.advance(400)
gap()
harness.advance(10)
var w = harness.serial_written()
if harness.has_oracle()
    harness.eq(w, harness.ml_pb_frame_want_config(WANT_NO_NODES), "want_config 69420")
else
    harness.ok(size(w) > 4, "want_config sent")
end
harness.serial_feed(my_info(ME), {"gap": true})
harness.serial_feed(config_complete(WANT_NO_NODES))
harness.advance(1000)
harness.eq(harness.status("meshtastic"), true, "ready after config_complete")
harness.eq(harness.value("meshtastic.state"), "ready")
harness.eq(harness.value("meshtastic.node"), "!22222222")
harness.expect_log("node !22222222 ready")
harness.expect_log("node firmware ?, 0 configuration warnings")

# ---- an open command from alice: held until the quiet gap confirms it
harness.serial_feed(dm(ALICE, "status", true, KEY), {"gap": true})
harness.advance(100)
harness.eq(size(harness.events("cmd")), 0, "held until the gap")
gap()
harness.advance(100)
var ev = harness.events("cmd")
harness.eq(size(ev), 1, "accepted after the gap")
harness.eq(ev[0]["values"]["cmd"], "STATUS")
harness.eq(ev[0]["values"]["sender"], "alice")
harness.eq(ev[0]["values"]["from"], "!11111111")
harness.eq(ev[0]["values"]["pki"], true)
harness.eq(harness.records("audit")[0]["detail"], "cmd: alice STATUS", "security log")
harness.advance(1000)
harness.eq(harness.value("meshtastic.accepted"), "1")

# ---- a stranger: nothing happens, its key is logged for pinning
harness.clear()
harness.serial_feed(dm(STRANGER, "status", true, bytes(rep("bb", 32))), {"gap": true})
gap()
harness.advance(1000)
harness.eq(size(harness.events()), 0, "a stranger: no event")
harness.eq(written(), "", "a stranger: no reply")
harness.eq(harness.value("meshtastic.strangers"), "1")
harness.expect_log("DM from !33333333 key " + rep("bb", 32))

# ---- alice's number without PKI (anyone can forge `from`): unproven, silent
harness.serial_feed(dm(ALICE, "status", false, nil), {"gap": true})
gap()
harness.advance(1000)
harness.eq(size(harness.events()), 0, "not PKI: no event")
harness.eq(harness.value("meshtastic.unproven"), "1")

# ---- a frame in misaligned data never becomes a command
harness.serial_feed(bytes("41") .. dm(ALICE, "status", true, KEY), {"gap": true})
gap()
harness.advance(15000)                           # past the open command's 10 s gap
harness.eq(size(harness.events("cmd")), 0, "junk before the frame: discarded")

# ---- a timed command without the time: a challenge code, then the answer
harness.clear()
harness.serial_feed(dm(ALICE, "lock", true, KEY), {"gap": true})
gap()
harness.advance(100)
var reply = written()
harness.ok(has(reply, "LOCK "), "the challenge reply: " + reply)
var at = string.find(reply, "LOCK ") + 5
var code = reply[at .. at + 5]
harness.eq(size(harness.events("cmd")), 0, "no command for the challenge")
harness.advance(1000)
harness.serial_feed(dm(ALICE, code, true, KEY), {"gap": true})
gap()
harness.advance(100)
ev = harness.events("cmd")
harness.eq(size(ev), 1, "the code answers the challenge")
harness.eq(ev[0]["values"]["cmd"], "LOCK")

# ---- a refusal: the event and a reply
harness.clear()
harness.advance(25000)                           # past the 20 s reply gap
harness.serial_feed(dm(ALICE, "lo-ck", true, KEY), {"gap": true})
gap()
harness.advance(100)
ev = harness.events("refused")
harness.eq(size(ev), 1, "a malformed word is refused")
harness.eq(ev[0]["values"]["reason"], "format")
harness.ok(size(written()) > 0, "with a reply")

# ---- meshtastic.send from a rule
harness.clear()
harness.eq(harness.action("send", {"to": "alice", "text": "hello from the car"}), "ok")
harness.advance(100)
harness.ok(has(written(), "hello from the car"), "meshtastic.send wrote the text")
# a whole 200-byte reply (firmware 1918: action texts up to 255 bytes, were 47)
var long = ""
while size(long) < 200 long += "0123456789" end
harness.clear()
harness.eq(harness.action("send", {"to": "alice", "text": long}), "ok")
harness.advance(100)
harness.ok(has(written(), long), "a 200-byte text arrives whole")
harness.eq(harness.action("send", {"to": "bob", "text": "x"}), "ok")
harness.advance(1100)
harness.eq(harness.value("meshtastic.send_errors"), "1", "an unknown destination")
harness.expect_log("meshtastic.send: unknown destination bob")

# ---- the heartbeat, then a silent radio
harness.serial_written()
harness.advance(301000)
w = harness.serial_written()
if harness.has_oracle()
    harness.eq(w, harness.ml_pb_frame_heartbeat(), "a heartbeat after heartbeat_s")
end
harness.advance(900000)
harness.eq(harness.value("meshtastic.sessions_lost"), "1", "15 min without a frame")
harness.expect_log("node session lost (silent): new handshake")
harness.eq(harness.value("meshtastic.state"), "handshake")
harness.eq(harness.status("meshtastic"), false)

# ---- unplugged
harness.serial_detach()
harness.advance(1100)
harness.eq(harness.value("meshtastic.state"), "wait_port")

# ---- cost: the busiest callback against half of cpu normal's 200 ms (handshake.be)
var most = harness.state()["call_us_max_since"]
harness.ok(most < 100000, "at most " + str(most) + " us in one call")
