# ridgid: reads RIDGID 18V OCTANE batteries over Bluetooth and sends their
# charge, voltage and temperature to Home Assistant.
#
# The batteries are a list (settings name1..name4 and addr1..addr4), each a
# name and an optional address ("aa:bb:cc:dd:ee:ff", " random" at the end
# when Find device picked a random one). A passive scan hears the batteries that are awake
# (they advertise as "RIDGID Battery"); a row without an address takes the
# next battery heard. Every poll_s seconds each battery that was heard in the
# last minute gets a short connection (a lease): three reads, then the
# add-on disconnects. Nothing is written to the battery.
#
# Readings go into the car-value table as <NAME>_SOC (%, estimated from the
# voltage), <NAME>_V, <NAME>_TEMP and, when switched on, <NAME>_A and
# <NAME>_CYCLES. A value expires when the battery has not been read for three
# polls (at least 15 minutes). A battery turns its Bluetooth off when idle:
# press its gauge button for 3 to 5 seconds, or put it on a charger, to wake
# it. It does not advertise while the RIDGID app is connected to it.
import string

var D = load("decode.be")

var ROWS = 4
var TICK_MS = 5000
var HEARD_MS = 60000                    # a battery heard this recently is awake
var RETRY_MS = 60000                    # after a failed connect
var SESSION_MS = 30000                  # a session longer than this is ended
var rows = []                           # [{name, addr, type, seen, next, reads, fails}]
var sends = {}
var poll_ms = 300000
var ttl_s = 900
var busy = nil                          # the row of the session, or nil
var busy_since = 0
var last_connect = -100000
var EVERY_MS = 15000                    # the manifest's ble.every_s

def norm(a) return string.tolower(a) end

def trim(s)
    while size(s) > 0 && (s[0] == " " || s[0] == "\t") s = s[1 ..] end
    while size(s) > 0 && (s[size(s) - 1] == " " || s[size(s) - 1] == "\t")
        s = s[0 .. size(s) - 2]
    end
    return s
end

# a name for the car-value table: A-Z, 0-9 and _ only, upper case; "" = none
def clean_name(n)
    var u = string.toupper(n)
    var out = ""
    for k: 0 .. size(u) - 1
        var c = u[k]
        if (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c == "_" out += c end
    end
    return out
end

# the address part of a picked value: "aa:bb:cc:dd:ee:ff random" -> "aa:bb:cc:dd:ee:ff"
def addr_of(s)
    if s == nil return "" end
    s = trim(s)
    return size(s) >= 17 ? norm(s[0 .. 16]) : ""
end

def load_rows()
    var cfg = settings()
    rows = []
    for k: ["soc", "v", "temp", "amps", "cycles"]
        sends[k] = cfg["send_" + k]
    end
    poll_ms = cfg["poll_s"] * 1000
    ttl_s = cfg["poll_s"] * 3
    if ttl_s < 900 ttl_s = 900 end
    for i: 1 .. ROWS
        var s = cfg["name" + str(i)]
        var a = addr_of(cfg["addr" + str(i)])
        if s == nil s = "" end
        s = trim(s)
        if s == "" && a == "" continue end
        var n = clean_name(s)
        var dup = (n == "")
        for r: rows
            if r["name"] == n || (a != "" && r["addr"] == a) dup = true end
        end
        if dup
            log(string.format("ridgid: battery %d left out: it needs a name, and each "
                              "name and address can be used once", i))
            continue
        end
        rows.push({"name": n, "addr": a, "type": "public", "seen": 0, "next": 0,
                   "reads": 0, "fails": 0})
    end
end

def row_of(addr)
    for r: rows
        if r["addr"] == addr return r end
    end
    for r: rows
        if r["addr"] == ""
            r["addr"] = addr
            log(string.format("ridgid: %s is ..%s", r["name"], addr[12 ..]))
            return r
        end
    end
    return nil
end

def heard()
    var c = 0
    var now = millis()
    for r: rows
        if r["seen"] > 0 && now - r["seen"] < HEARD_MS c += 1 end
    end
    return c
end

def on_adv(a)
    var n = a["name"]
    if n == nil || string.find(n, D.NAME_PREFIX) != 0 return end
    var r = row_of(norm(a["addr"]))
    if r == nil return end
    r["seen"] = millis()
    r["type"] = a["addr_type"] == 1 ? "random" : "public"
    set_value("awake", heard())
end

# ---- a session: connect, read STATE, MODE (and CYCLES), disconnect --------

def finish(r, ok)
    if r == nil return end
    if ok
        r["reads"] += 1
        r["fails"] = 0
        r["next"] = millis() + poll_ms
    else
        r["fails"] += 1
        r["next"] = millis() + RETRY_MS
    end
end

def end_session(ok)
    var r = busy
    busy = nil
    finish(r, ok)
    if ble.connected() ble.disconnect() end
end

def send(r, st, md, cyc)
    var n = r["name"]
    if sends["soc"] publish(n + "_SOC", st["soc"], "%", ttl_s) end
    if sends["v"] publish(n + "_V", st["volts"], "V", ttl_s) end
    if sends["temp"] publish(n + "_TEMP", st["temp_c"], "°C", ttl_s) end
    if sends["amps"] publish(n + "_A", st["amps"], "A", ttl_s) end
    if sends["cycles"] && cyc != nil publish(n + "_CYCLES", cyc, "", ttl_s) end
    var mode = md != nil ? md["mode_name"] : "?"
    set_value("last", string.format("%s %d%% %.2f V %d C %s", n, st["soc"],
              st["volts"], st["temp_c"], mode))
end

def read_cycles(r, st, md)
    ble.read(D.SVC, D.CYCLES, def (data, err)
        if busy != r return end
        send(r, st, md, data != nil ? D.cycles(data) : nil)
        end_session(true)
    end)
end

def read_mode(r, st)
    ble.read(D.SVC, D.MODE, def (data, err)
        if busy != r return end
        var md = data != nil ? D.mode(data) : nil
        if sends["cycles"]
            read_cycles(r, st, md)
        else
            send(r, st, md, nil)
            end_session(true)
        end
    end)
end

def read_state(r)
    var ok = ble.read(D.SVC, D.STATE, def (data, err)
        if busy != r return end
        var st = data != nil ? D.state(data) : nil
        if st == nil
            log(string.format("ridgid: %s: no reading (%s)", r["name"],
                err != nil ? err : "too short"))
            end_session(false)
            return
        end
        read_mode(r, st)
    end)
    if !ok end_session(false) end
end

def on_connect(r, ok, info)
    if busy != r return end
    if !ok
        log(string.format("ridgid: %s: no connection (%s)", r["name"], info["reason"]))
        busy = nil
        finish(r, false)
        return
    end
    read_state(r)
end

def on_disconnect(reason)
    if busy != nil
        log(string.format("ridgid: %s: disconnected during a read (%s)", busy["name"], reason))
        var r = busy
        busy = nil
        finish(r, false)
    end
end

def tick()
    var now = millis()
    if busy != nil
        if now - busy_since > SESSION_MS
            log(string.format("ridgid: %s: the read took too long", busy["name"]))
            end_session(false)
        end
        return
    end
    if now - last_connect < EVERY_MS return end
    for r: rows
        if r["addr"] != "" && r["seen"] > 0 && now - r["seen"] < HEARD_MS &&
           now >= r["next"]
            busy = r
            busy_since = now
            last_connect = now
            var go = ble.connect(r["addr"], {"addr_type": r["type"]},
                                 def (ok, info) on_connect(r, ok, info) end)
            if !go                                 # refused at once (a W line says why):
                busy = nil                         # try again after every_s, not a failure
                r["next"] = now + EVERY_MS
            end
            return
        end
    end
end

def scan()
    return ble.scan({"name_prefix": "RIDGID", "max_rate": 2}, on_adv)
end

def on_state(s)
    set_value("scanning", s["scanning"])
    if s["enabled"] && !s["scanning"] scan() end
end

def minute()
    var line = "ridgid: reads"
    for r: rows
        line += string.format(" %s %d/%d", r["name"], r["reads"], r["fails"])
    end
    log(line)
end

# for the tests (harness.call)
def counts()
    var o = []
    for r: rows o.push([r["reads"], r["fails"]]) end
    return o
end

load_rows()
set_value("awake", 0)
ble.on_state(on_state)
ble.on_disconnect(on_disconnect)
if ble.state()["enabled"] scan() end
every(TICK_MS, tick)
every(300000, minute)
