# alpicool: an Alpicool 12 V compressor fridge (C40 and others of the same
# app) over Bluetooth: its temperatures, set points, battery and modes go to
# Home Assistant, and rule actions can switch it, set its temperature and
# change its modes.
#
# One connection is held ("long" in the manifest): connect to the address of
# the setting addr, subscribe to the answers, send Bind once (the fridge shows
# "APP"; no answer in 5 s is fine), then ask for the status every poll_s. A
# dropped link is connected again after 10 s, then after longer pauses up to
# a minute. While connected the fridge does not advertise and its phone app
# cannot connect.
#
# Commands are refused (one log line) until the setting `commands` is on.
# Each command is logged, written, then the status is asked for again and the
# log says whether the fridge took it.
#
# Diagnostics: the last 50 frames sent and received (and connection events)
# are kept in memory. The action `trace` writes them to trace.txt in the
# add-on's SD folder; so does a command that failed or a frame that could not
# be read (at most once a minute).
import string

var DR = load("decode.be")
var D = DR[0]
var Reader = DR[1]

var VERSION = "0.1.0"
var TICK_MS = 1000
var ANSWER_MS = 5000                    # bind and status answers
var CHUNK_MS = 150                      # between the chunks of one frame
var CHECK_MS = 300                      # after a command, before the read-back
var RING = 50
var MISSES_MAX = 3                      # status timeouts in a row: reconnect
var TRACE_GAP_MS = 60000                # automatic traces

var cfg = nil
var addr = ""
var poll_ms = 30000
var ttl_s = 90
var link = "down"                       # down, connecting, up
var next_connect = 0
var backoff_ms = 10000
var bound = false                       # Bind sent once this run
var bind_until = 0                      # waiting for the bind answer until then
var next_poll = 0
var wait_until = 0                      # waiting for a status until then (0: not)
var misses = 0
var st = nil                            # the last status (decode.be's map)
var st_ms = 0
var reader = Reader()
var resp = true                         # write with response, until refused
var txq = []                            # frames to send: [frame, tag]
var tx = nil                            # the frame being sent: {chunks, i, tag}
var cmd = nil                           # the command waiting for its read-back
var ring = []                           # "millis dir hex-or-text", oldest first
var say_reading = false                 # log the first reading after a connect
var last_trace = -TRACE_GAP_MS
var PUB_GAP_MS = 2000                   # publish at most this often (the rate is 10 a second)
var last_pub = -PUB_GAP_MS
var pub_due = false
var counts = {"status": 0, "timeouts": 0, "bad_sum": 0, "junk": 0, "errors": 0,
              "connects": 0, "drops": 0}

# ---- the ring -------------------------------------------------------------

def note(dir, what)
    ring.push(string.format("%d %s %s", millis(), dir, what))
    if size(ring) > RING ring.remove(0) end
end

def trace_text()
    var t = [string.format("alpicool %s trace at %d ms; link %s; write chunks %d bytes",
                           VERSION, millis(), link, D.CHUNK),
             string.format("counts: status %d, timeouts %d, bad sums %d, junk bytes %d, "
                           "errors %d, connects %d, drops %d", counts["status"],
                           counts["timeouts"], counts["bad_sum"], counts["junk"],
                           counts["errors"], counts["connects"], counts["drops"]),
             "last status: " + (st != nil ? st["raw"].tohex() : "none"),
             "ms dir data (tx: a write, rx: a notification, --: an event)"]
    for e: ring t.push(e) end
    t.push("")
    return t.concat("\n")
end

def write_trace(why)
    var ok = sd.write("trace.txt", trace_text())
    if ok
        log(string.format("alpicool: %d %s written to trace.txt (%s)", size(ring),
            size(ring) == 1 ? "frame" : "frames", why))
    else
        log(string.format("alpicool: trace.txt not written: %s", str(sd.error())))
    end
    return ok
end

def auto_trace(why)
    if millis() - last_trace < TRACE_GAP_MS return end
    last_trace = millis()
    write_trace(why)
end

# ---- publishing -------------------------------------------------------------

def unit_text() return (st != nil && st["unit"] == 1) ? "°F" : "°C" end

def send_values()
    pub_due = false
    last_pub = millis()
    var u = unit_text()
    publish("fridge_left_temp", st["left_temp"], u, ttl_s)
    publish("fridge_left_set", st["left_target"], u, ttl_s)
    if st["dual"]
        publish("fridge_right_temp", st["right_temp"], u, ttl_s)
        publish("fridge_right_set", st["right_target"], u, ttl_s)
    end
    publish("fridge_on", st["on"] ? 1 : 0, "", ttl_s)
    publish("fridge_eco", st["eco"] ? 1 : 0, "", ttl_s)
    publish("fridge_locked", st["locked"] ? 1 : 0, "", ttl_s)
    publish("fridge_saver", st["saver"], "", ttl_s)
    publish("fridge_battery_v", st["bat_v"], "V", ttl_s)
    if st["bat_pct"] != nil publish("fridge_battery_pct", st["bat_pct"], "%", ttl_s) end
    publish("fridge_unit", st["unit"], "", ttl_s)
    if st.find("run_status") != nil
        publish("fridge_run_status", st["run_status"], "", ttl_s)
    end
    var line = string.format("%s %d%s set %d, %.1f V", st["on"] ? "on" : "off",
                             st["left_temp"], u, st["left_target"], st["bat_v"])
    if st["dual"]
        line += string.format(", right %d set %d", st["right_temp"], st["right_target"])
    end
    if st["eco"] line += ", eco" end
    set_value("last", line)
    if say_reading
        say_reading = false
        log("alpicool: reading: " + line)
    end
end

# ---- sending: frames in 20 byte chunks, 150 ms apart --------------------------

def send_next() end                     # defined below

def tx_failed(err)
    var t = tx
    tx = nil
    txq = []
    log(string.format("alpicool: write of %s failed (%s)", t["tag"], str(err)))
    counts["errors"] += 1
    if cmd != nil && cmd["tag"] == t["tag"]
        log(string.format("alpicool: %s: not sent", cmd["name"]))
        cmd = nil
    end
    auto_trace("a write failed")
end

def write_chunk()
    if tx == nil || link != "up" return end
    var t = tx
    var c = t["chunks"][t["i"]]
    note("tx", c.tohex())
    var r = ble.write(D.SVC, D.WRITE, c, {"response": resp}, def (ok, err)
        if tx != t return end
        if !ok
            if resp && err != "disconnected"
                resp = false            # some fridges only write without response
                log(string.format("alpicool: a write with response was refused (%s), "
                    "writing without response from now on", str(err)))
                write_chunk()
                return
            end
            tx_failed(err)
            return
        end
        t["i"] += 1
        if t["i"] >= size(t["chunks"])
            tx = nil
            if cmd != nil && cmd["tag"] == t["tag"] cmd["sent"] = millis() end
            send_next()
        else
            after(CHUNK_MS, write_chunk)
        end
    end)
    if !r tx_failed("refused") end
end

send_next = def ()
    if tx != nil || size(txq) == 0 || link != "up" return end
    var q = txq[0]
    txq.remove(0)
    tx = {"chunks": D.chunks(q[0], D.CHUNK), "i": 0, "tag": q[1], "t": millis()}
    write_chunk()
end

def send(frame, tag)
    txq.push([frame, tag])
    send_next()
end

def ask_status()
    if wait_until != 0 return end
    wait_until = millis() + ANSWER_MS
    send(D.query(), "query")
end

# ---- receiving ------------------------------------------------------------------

def check_command() end                 # defined below

def got_status(p)
    var s = D.status(p)
    if s == nil
        counts["errors"] += 1
        log(string.format("alpicool: a status of %d bytes could not be read", size(p)))
        auto_trace("a status could not be read")
        return
    end
    st = s
    st_ms = millis()
    wait_until = 0
    misses = 0
    counts["status"] += 1
    if millis() - last_pub >= PUB_GAP_MS send_values() else pub_due = true end
    check_command()
end

def on_frame(f)
    var c = f["cmd"]
    var n = size(f["payload"])
    if f["sum"] != "ok" && f["sum"] != "doubled"
        counts["bad_sum"] += 1
    end
    if c == D.BIND
        if bind_until != 0
            bind_until = 0
            log("alpicool: bound")
            next_poll = 0
        end
    elif D.is_status(c, n)
        got_status(f["payload"])
    elif c == D.QUERY || c == D.RESET
        got_status(f["payload"])        # too short: logged and traced there
    end                                 # SET and target echoes: nothing to do
end

def on_notify(data)
    note("rx", data.tohex())
    var j = reader.junk
    for f: reader.feed(data) on_frame(f) end
    if reader.junk != j
        counts["junk"] += reader.junk - j
        auto_trace("bytes that are not a frame")
    end
end

# ---- commands -------------------------------------------------------------------

def refuse(name, why)
    log(string.format("alpicool: %s refused: %s", name, why))
    return false
end

def can_command(name)
    if !cfg["commands"]
        return refuse(name, "commands are off (setting commands)")
    end
    if link != "up" return refuse(name, "not connected to the fridge") end
    if st == nil return refuse(name, "no status from the fridge yet") end
    if cmd != nil return refuse(name, "the last command (" + cmd["name"] + ") is not done") end
    return true
end

def run_command(name, desc, frame, check)
    log(string.format("alpicool: %s: %s", name, desc))
    note("--", name + ": " + desc)
    cmd = {"name": name, "desc": desc, "check": check, "tag": name, "sent": 0,
           "asked": false}
    send(frame, name)
end

check_command = def ()
    if cmd == nil || cmd["sent"] == 0 || !cmd["asked"] return end
    var c = cmd
    cmd = nil
    if c["check"](st)
        log(string.format("alpicool: %s: the fridge took it", c["name"]))
    else
        log(string.format("alpicool: %s: the fridge did not take it", c["name"]))
        counts["errors"] += 1
        auto_trace("a command did not take")
    end
end

def as_bool(v)
    if type(v) == "bool" return v end
    if type(v) == "int" || type(v) == "real" return v != 0 end
    if type(v) == "string"
        var s = string.tolower(v)
        if s == "true" || s == "on" || s == "1" || s == "yes" return true end
        if s == "false" || s == "off" || s == "0" || s == "no" return false end
    end
    return nil
end

def as_int(v)
    if type(v) == "int" return v end
    if type(v) == "real" return int(v < 0 ? v - 0.5 : v + 0.5) end
    if type(v) == "string" && size(v) > 0 && size(v) <= 6
        var k = (v[0] == "-" || v[0] == "+") ? 1 : 0
        if k == size(v) return nil end
        for i: k .. size(v) - 1
            if v[i] < "0" || v[i] > "9" return nil end
        end
        return int(v)
    end
    return nil
end

def act_power(a)
    var on = as_bool(a.find("on"))
    if on == nil return refuse("power", "give on: true or false") end
    if !can_command("power") return end
    run_command("power", on ? "on" : "off", D.set_all(st["raw"], {"on": on}),
                def (s) return s["on"] == on end)
end

def act_set_temp(a)
    var zone = a.find("zone")
    zone = zone == nil ? "left" : string.tolower(str(zone))
    if zone != "left" && zone != "right" return refuse("set_temp", "zone is left or right") end
    var t = as_int(a.find("temp"))
    if t == nil return refuse("set_temp", "give temp: a whole number") end
    if !can_command("set_temp") return end
    if zone == "right" && !st["dual"]
        return refuse("set_temp", "this fridge has one zone")
    end
    var r = D.range(st)
    var want = t < r[0] ? r[0] : (t > r[1] ? r[1] : t)
    var u = unit_text()
    var desc = string.format("%s to %d%s", zone, want, u)
    if want != t desc += string.format(" (asked %d, the fridge allows %d to %d)", t, r[0], r[1]) end
    var key = zone + "_target"
    run_command("set_temp", desc, D.set_target(zone, want),
                def (s) return s.find(key) == want end)
end

def act_mode(a)
    var ch = {}
    var parts = []
    if a.find("eco") != nil
        var v = as_bool(a["eco"])
        if v == nil return refuse("mode", "eco is true or false") end
        ch["eco"] = v
        parts.push(v ? "eco" : "max")
    end
    if a.find("lock") != nil
        var v = as_bool(a["lock"])
        if v == nil return refuse("mode", "lock is true or false") end
        ch["locked"] = v
        parts.push(v ? "locked" : "unlocked")
    end
    if a.find("saver") != nil
        var v = a["saver"]
        var n = as_int(v)
        if n == nil && type(v) == "string" n = D.SAVERS.find(string.tolower(v)) end
        if n == nil || n < 0 || n > 2
            return refuse("mode", "saver is low, mid or high (0, 1, 2)")
        end
        ch["saver"] = n
        parts.push("battery protection " + D.SAVERS[n])
    end
    if size(ch) == 0 return refuse("mode", "give eco, lock or saver") end
    if !can_command("mode") return end
    run_command("mode", parts.concat(", "), D.set_all(st["raw"], ch), def (s)
        for k: ch.keys()
            if s[k] != ch[k] return false end
        end
        return true
    end)
end

def act_trace(a)
    note("--", "trace asked for")
    write_trace("asked for")
end

# ---- the link -------------------------------------------------------------------

def set_link(s)
    link = s
    set_value("link", s)
end

def lost(why)
    if link == "down" return end
    set_link("down")
    counts["drops"] += 1
    note("--", "link down: " + why)
    tx = nil
    txq = []
    wait_until = 0
    bind_until = 0
    reader.reset()
    next_connect = millis() + backoff_ms
    if cmd != nil
        log(string.format("alpicool: %s: the link ended before the fridge confirmed it",
                          cmd["name"]))
        cmd = nil
        counts["errors"] += 1
        auto_trace("the link ended during a command")
    end
end

def on_connect(ok, info)
    if link != "connecting" return end
    if !ok
        set_link("down")
        note("--", "connect failed: " + str(info["reason"]))
        log(string.format("alpicool: no connection (%s), next try in %d s",
                          str(info["reason"]), backoff_ms / 1000))
        next_connect = millis() + backoff_ms
        backoff_ms = backoff_ms * 2 > 60000 ? 60000 : backoff_ms * 2
        return
    end
    set_link("up")
    counts["connects"] += 1
    backoff_ms = 10000
    note("--", "connected, mtu " + str(info.find("mtu")))
    log(string.format("alpicool: connected (mtu %s)", str(info.find("mtu"))))
    say_reading = true
    if !ble.subscribe(D.SVC, D.NOTIFY, on_notify)
        log("alpicool: the answers characteristic could not be subscribed to")
        ble.disconnect()
        lost("subscribe refused")
        return
    end
    misses = 0
    next_poll = millis()
    if cfg["bind"] && !bound
        bound = true
        bind_until = millis() + ANSWER_MS
        log("alpicool: bind sent (the fridge shows APP; no answer is fine)")
        send(D.bind(), "bind")
        return
    end
    next_poll = millis() + poll_ms
    ask_status()
end

def on_disconnect(reason)
    if link != "down" log(string.format("alpicool: disconnected (%s)", reason)) end
    lost(reason)
end

def connect()
    if !ble.state()["enabled"] return end
    set_link("connecting")
    note("--", "connect")
    var go = ble.connect(addr, {"timeout_ms": 10000}, on_connect)   # addr may end in " random"
    if !go
        set_link("down")
        next_connect = millis() + backoff_ms
    end
end

def tick()
    var now = millis()
    if pub_due && st != nil && now - last_pub >= PUB_GAP_MS send_values() end
    if link == "down"
        if now >= next_connect connect() end
        return
    end
    if link != "up" return end
    if tx != nil && now - tx["t"] > ANSWER_MS         # a write that is never answered
        tx_failed("no answer to the write in 5 s")
    end
    if bind_until != 0
        if now < bind_until return end
        bind_until = 0
        log("alpicool: no answer to bind in 5 s, going on without it")
    end
    if wait_until != 0 && now >= wait_until
        wait_until = 0
        misses += 1
        counts["timeouts"] += 1
        note("--", "no status in 5 s")
        if cmd != nil && cmd["asked"]
            log(string.format("alpicool: %s: no status after it, not confirmed", cmd["name"]))
            cmd = nil
            counts["errors"] += 1
            auto_trace("no status after a command")
        end
        if misses >= MISSES_MAX
            log(string.format("alpicool: no status %d times, connecting again", misses))
            ble.disconnect()
            lost("no answers")
            return
        end
    end
    if cmd != nil && cmd["sent"] != 0 && !cmd["asked"] && now - cmd["sent"] >= CHECK_MS
        cmd["asked"] = true
        wait_until = 0
        ask_status()
        return
    end
    if now >= next_poll && tx == nil && cmd == nil
        next_poll = now + poll_ms
        ask_status()
    end
end

# for the tests (harness.call)
def ring_hex(dir)
    var o = []
    for e: ring
        var f = string.split(e, " ")
        if f[1] == dir o.push(f[2]) end
    end
    return o
end

def start()
    cfg = settings()
    poll_ms = cfg["poll_s"] * 1000
    ttl_s = cfg["poll_s"] * 3
    addr = string.tolower(cfg["addr"])
    on_action("power", act_power)
    on_action("set_temp", act_set_temp)
    on_action("mode", act_mode)
    on_action("trace", act_trace)
    var ok = size(addr) >= 17                  # "aa:bb:cc:dd:ee:ff[ random]"
    if ok
        for i: 0 .. 16
            var c = addr[i]
            if i % 3 == 2
                if c != ":" ok = false end
            elif !((c >= "0" && c <= "9") || (c >= "a" && c <= "f"))
                ok = false
            end
        end
    end
    if !ok
        set_value("link", "no address")
        log("alpicool: no fridge picked. Use Find device in the settings, then restart the add-on")
        return
    end
    set_link("down")
    ble.on_disconnect(on_disconnect)
    every(TICK_MS, tick)
end

start()
