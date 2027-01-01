# ecoflow: an EcoFlow Delta 3 Plus power station over Bluetooth: its battery,
# power in and out and its outputs go to Home Assistant, and rule actions can
# switch its AC, 12 V and USB outputs. Ported from the Home Assistant
# integration ha-ef-ble (Apache-2.0, see NOTICE and README.md).
#
# One connection is held ("long" in the manifest). After it comes up:
#   services  find the station's two characteristics (0002/0003, or Nordic UART)
#   pubkey    send our secp160r1 public key, get the station's; the shared
#             secret gives an AES key (its first 16 bytes) and IV (its MD5)
#   keyinfo   ask for the key info: srand (16 bytes) and seed (2), encrypted;
#             the session key is MD5(16 bytes of the key table at the seed's
#             place, then srand)
#   status    the auth status request (35:89), encrypted with the session key
#   auth      the login (35:86): MD5(user_id + serial) as upper-case hex
#   ok        the station's reports (FE:15) arrive by themselves; the station
#             report (03:2F, the pack voltage) is asked for every 5 s, and the
#             station's time request (01:52) is answered when the clock is set
# Each step waits 10 s at most. A failed login is logged and traced, the
# link is ended and tried again later (10 minutes after the station refused
# the login itself).
#
# Commands are refused (one log line) until the setting `commands` is on.
# Each command is logged, sent, and confirmed from the reports that follow.
#
# Diagnostics: the last 80 frames (decrypted packets as src>dst set:id and
# payload) and events are kept in memory; the action `trace` writes them to
# trace.txt in the add-on's SD folder, as does a failed login, a packet or
# report that could not be read and a command that did not take (at most
# once a minute). Never in it, nor in the log: the user id, the login, the
# keys and the shared secret (their lengths only).
import string

var PR = load("proto.be")
var E = PR[0]
var Reader = PR[1]
var KT = load("keydata.be")
var KD = KT[0]                          # the key table, 65280 bytes in 16 strings of 4 KB;
var KZ = {}                             # its zero bytes are 01 there, their places here
                                        # (a Berry string literal ends at a NUL)
for z: KT[1] KZ[z] = true end
KT = nil

var VERSION = "0.1.0"
var TICK_MS = 1000
var STEP_MS = 10000                     # each step of the login
var CMD_MS = 15000                      # a command's confirmation
var QUIET_MS = 120000                   # no frame in this long: connect again
var REPUB_MS = 30000                    # values sent again while nothing changes
var PUB_GAP_MS = 2000
var TTL_S = 90
var RING = 80
var HEX_MAX = 400                       # bytes of a payload in the ring
var TRACE_GAP_MS = 60000
var REFUSED_MS = 600000                 # after the station refused the login
var UNDEC_MAX = 5                       # packets in a row that cannot be read
var POLL_MS = 5000                      # the station report (03:2F), as delta3_plus.py asks
var TIME_GAP_MS = 30000                 # time answers at most this often (commands.py)

var cfg = nil
var addr = ""
var link = "down"                       # down, connecting, up
var stage = "idle"                      # idle, services, pubkey, keyinfo, status, auth, ok, failed
var say_reading = false                 # log the first reading after a login
var stage_until = 0
var reached = "none"                    # the last step that was answered
var last_err = "none"
var next_connect = 0
var backoff_ms = 10000
var mtu = 0
var svc = nil
var wchr = nil
var nchr = nil
var kp = nil                            # our key pair, during the exchange only
var key = nil                           # the AES key: the shared one, then the session's
var iv = nil
var reader = Reader()
var txq = []
var tx = nil                            # [frame, tag, when, number]
var tx_n = 0
var tx_frames = []                      # the last frames written (for the tests)
var st = {}                             # the station's state, the reports merged
var st_ms = 0
var rx_ms = 0
var last_pub = -PUB_GAP_MS
var pub_due = false
var undec = 0
var cmd = nil
var next_poll = 0
var last_time = -TIME_GAP_MS
var ring = []
var last_trace = -TRACE_GAP_MS
var counts = {"reports": 0, "packets": 0, "undecodable": 0, "bad_crc": 0, "junk": 0,
              "logins": 0, "login_fails": 0, "connects": 0, "drops": 0, "errors": 0,
              "station": 0, "time_asks": 0, "gaps": 0}

# ---- the ring and the trace --------------------------------------------------

# an entry is [ms, dir, text, data]: data is bytes or nil, made hex (cut at
# HEX_MAX bytes) only when the trace is written
def note(dir, what, data)
    ring.push([millis(), dir, what, data])
    if size(ring) > RING ring.remove(0) end
end

def hexcap(b)
    if size(b) <= HEX_MAX return b.tohex() end
    return b[0 .. HEX_MAX - 1].tohex() + string.format("... (%d bytes)", size(b))
end

def entry_text(e)
    return string.format("%d %s %s", e[0], e[1], e[2]) + (e[3] != nil ? hexcap(e[3]) : "")
end

def pkt_text(src, dst, cs, ci, what)
    return string.format("%02X>%02X %02X:%02X %s", src, dst, cs, ci, what)
end

def trace_head()
    var sn = cfg["serial"]
    var t = [string.format("ecoflow %s trace at %d ms; link %s; step %s; last step answered %s",
                           VERSION, millis(), link, stage, reached),
             "last error: " + last_err,
             string.format("settings: serial number %s (%d characters), EcoFlow user id %s, commands %s",
                           sn[0 .. 3], size(sn), size(cfg["user_id"]) > 0 ? "set" : "not set",
                           cfg["commands"] ? "on" : "off"),
             string.format("gatt: service %s, write %s, notify %s, mtu %d", str(svc), str(wchr),
                           str(nchr), mtu)]
    var c = []
    for k: counts.keys() c.push(k + " " + str(counts[k])) end
    t.push("counts: " + c.concat(", "))
    t.push("state: " + str(st))
    t.push("ms dir data (tx: written, rx: received, --: an event; a packet is src>dst set:id payload)")
    t.push("")
    return t.concat("\n")
end

# the head, then the ring in pieces of 16 KB at most (an SD call's limit),
# so the whole text is never built
def write_trace(why)
    var ok = sd.write("trace.txt", trace_head())
    var part = []
    var n = 0
    for i: 0 .. size(ring)
        var e = i < size(ring) ? entry_text(ring[i]) + "\n" : nil
        if ok && size(part) > 0 && (e == nil || n + size(e) > 16000)
            ok = sd.append("trace.txt", part.concat())
            part = []
            n = 0
        end
        if e != nil part.push(e) n += size(e) end
    end
    if ok
        log(string.format("%d %s written to trace.txt (%s)", size(ring),
            size(ring) == 1 ? "frame" : "frames", why))
    else
        log(string.format("trace.txt not written: %s", str(sd.error())))
    end
    return ok
end

def auto_trace(why)
    if millis() - last_trace < TRACE_GAP_MS return end
    last_trace = millis()
    write_trace(why)
end

# ---- publishing -------------------------------------------------------------

def r1(x) return int(x * 10 + (x < 0 ? -0.5 : 0.5)) / 10.0 end
def is_on(x) return (x & 2) != 0 end    # flow_info: 2 or 3 is on

def send_values()
    pub_due = false
    last_pub = millis()
    var s = st
    def num(n, k, u)
        if s.contains(k) publish(n, r1(s[k]), u, TTL_S) end
    end
    def sw(n, k)
        if s.contains(k) publish(n, is_on(s[k]) ? 1 : 0, "", TTL_S) end
    end
    num("ecoflow_soc", "soc", "%")
    num("ecoflow_in_w", "in_w", "W")
    num("ecoflow_out_w", "out_w", "W")
    num("ecoflow_ac_in_w", "ac_in_w", "W")
    var solar = 0.0
    if s.find("pv1_type") == 2 && s.contains("pv1_w") solar += s["pv1_w"] end
    if s.find("pv2_type") == 2 && s.contains("pv2_w") solar += s["pv2_w"] end
    publish("ecoflow_solar_w", r1(solar), "W", TTL_S)
    sw("ecoflow_ac_on", "ac")
    sw("ecoflow_dc_on", "dc")
    sw("ecoflow_usb_on", "usb")
    num("ecoflow_chg_min", "chg_min", "min")
    num("ecoflow_dsg_min", "dsg_min", "min")
    num("ecoflow_temp", "temp", "°C")
    if s.contains("batt_v") publish("ecoflow_batt_v", s["batt_v"], "V", TTL_S) end
    var line = string.format("%s %%, in %s W, out %s W", str(s.find("soc") != nil ? r1(s["soc"]) : "?"),
                             str(s.find("in_w") != nil ? r1(s["in_w"]) : "?"),
                             str(s.find("out_w") != nil ? r1(s["out_w"]) : "?"))
    for k: ["ac", "dc", "usb"]
        if s.contains(k) line += string.format(", %s %s", k, is_on(s[k]) ? "on" : "off") end
    end
    set_value("last", line)
    if say_reading
        say_reading = false
        log("reading: " + line)
    end
end

# ---- sending: one write at a time, with response -----------------------------

def send_next() end                     # defined below
def lost(why) end

def tx_failed(err)
    var t = tx
    tx = nil
    txq = []
    counts["errors"] += 1
    last_err = string.format("the write of %s failed (%s)", t[1], str(err))
    log(last_err)
    note("--", last_err)
    if cmd != nil && cmd["sent"] == 0
        log(string.format("%s: not sent", cmd["name"]))
        cmd = nil
    end
    auto_trace("a write failed")
end

send_next = def ()
    if tx != nil || size(txq) == 0 || link != "up" return end
    var t = txq[0]
    txq.remove(0)
    tx_n += 1
    var n = tx_n
    tx = [t[0], t[1], millis(), n]
    tx_frames.push(t[0])
    if size(tx_frames) > 8 tx_frames.remove(0) end
    var r = ble.write(svc, wchr, t[0], {"response": t[1] != "poll"}, def (ok, err)
        if tx == nil || tx[3] != n return end
        if !ok tx_failed(err) return end
        tx = nil
        if cmd != nil && cmd["tag"] == t[1] cmd["sent"] = millis() end
        send_next()
    end)
    if !r tx_failed("refused") end
end

def send(f, tag)
    txq.push([f, tag])
    send_next()
end

# a handshake step: plain, frame type 0
def send_step(pl, tag, shown)
    note("tx", "step " + shown)
    send(E.frame(0, pl), tag)
end

# a packet: encrypted with the session key, frame type 1
def send_pkt(src, dst, cs, ci, pl, ver, tag, shown)
    if shown != nil note("tx", pkt_text(src, dst, cs, ci, shown)) end
    var p = E.packet(src, dst, cs, ci, pl, ver)
    send(E.frame(1, crypto.aes_cbc_encrypt(key, iv, p)), tag)
end

# AES-CBC as the station does it (Type7Encryption): whole blocks, PKCS7
# padding cut when it is there
def decrypt(c)
    var n = size(c) - size(c) % 16
    if n == 0 return c end
    var b = n == size(c) ? c : c[0 .. n - 1]
    var p = crypto.aes_cbc_decrypt(key, iv, b)
    return p != nil ? p : crypto.aes_cbc_decrypt(key, iv, b, false)
end

# ---- the login ----------------------------------------------------------------

def set_stage(s)
    stage = s
    stage_until = millis() + STEP_MS
    set_value("stage", s)
end

def fail(why, refused)
    counts["login_fails"] += 1
    last_err = stage + ": " + why
    log(string.format("the login failed at %s: %s", stage, why))
    note("--", "login failed at " + stage + ": " + why)
    kp = nil
    key = nil
    iv = nil
    stage = "failed"
    set_value("stage", "failed")
    auto_trace("the login failed")
    ble.disconnect()
    lost("login failed")
    if refused
        next_connect = millis() + REFUSED_MS
        log("the add-on tries again in 10 minutes")
    end
end

def start_login()
    reader.reset()
    set_stage("pubkey")
    kp = crypto.ecdh_keypair("secp160r1")
    send_step(bytes("0100") + kp["pub"], "pubkey", "01 00 and our public key " + kp["pub"].tohex())
end

def got_pubkey(pl)
    reached = "pubkey"
    # the key's size by the curve number (connection.py _get_ecdh_type_size)
    var n = pl[2] == 1 ? 52 : (pl[2] == 2 ? 56 : 40)
    if n != 40
        return fail(string.format("the station offers a key of %d bytes (curve %d); only "
                                  "secp160r1 (40) is known", n, pl[2]), false)
    end
    var peer = pl[3 .. 42]
    note("rx", "step 01, the station's public key " + peer.tohex())
    var s = crypto.ecdh_shared("secp160r1", kp["priv"], peer)
    kp = nil
    if s == nil return fail("its public key: " + str(crypto.error()), false) end
    key = s[0 .. 15]
    iv = crypto.md5(s)
    note("--", string.format("shared secret: %d bytes (not shown)", size(s)))
    set_stage("keyinfo")
    send_step(bytes("02"), "keyinfo", "02 (the key info)")
end

# connection.py _gen_session_key: the two numbers it reads from the table and
# the two of srand, packed back little-endian, are those bytes as they are
def session_key(seed, srand)
    var pos = seed[0] * 16 + ((seed[1] - 1) & 0xFF) * 256
    if pos + 16 > 65280 return nil end
    var o = pos % 4096                  # 16 aligned bytes never cross a string
    var t = bytes().fromstring(KD[pos / 4096][o .. o + 15])
    for i: 0 .. 15
        if KZ.contains(pos + i) t[i] = 0 end
    end
    return crypto.md5(t + srand)
end

def got_keyinfo(pl)
    reached = "keyinfo"
    note("rx", string.format("step 02, the key info (%d bytes, not shown)", size(pl)))
    var d = decrypt(pl[1 ..])
    if size(d) < 18 return fail("the key info is too short", false) end
    var k = session_key(d[16 .. 17], d[0 .. 15])
    if k == nil
        return fail(string.format("the seed %s points outside the key table", d[16 .. 17].tohex()),
                    false)
    end
    key = k
    note("--", string.format("session key: %d bytes (not shown)", size(key)))
    set_stage("status")
    send_pkt(0x21, 0x35, 0x35, 0x89, bytes(), 3, "status", "(the auth status request)")
end

def send_login()
    set_stage("auth")
    var tok = bytes().fromstring(crypto.md5(cfg["user_id"] + cfg["serial"]).tohex())
    send_pkt(0x21, 0x35, 0x35, 0x86, tok, 3, "auth",
             string.format("(the login, %d bytes, not shown)", size(tok)))
end

var REFUSALS = {1: "the station wants a new login (NeedRefreshToken)",
                2: "an internal error of the station",
                3: "the station is bound to a different EcoFlow account than this user id: "
                   + "check EcoFlow user id",
                4: "set the station up in the EcoFlow app first, then restart the add-on",
                5: "the station could not read the login",
                6: "wrong EcoFlow user id or serial number (WrongKey)",
                7: "the station has too many devices paired: remove one in the EcoFlow app"}

def logged_in(how)
    stage = "ok"
    next_poll = millis() + POLL_MS
    reached = "auth"
    set_value("stage", "ok")
    backoff_ms = 10000
    counts["logins"] += 1
    log("logged in (" + how + ")")
    say_reading = true
    note("--", "logged in (" + how + ")")
end

# ---- receiving ----------------------------------------------------------------

def check_command(r) end                 # defined below

def got_report(pl)
    var r = E.report(pl)
    if r == nil
        counts["undecodable"] += 1
        last_err = "a report could not be decoded"
        log(string.format("a report of %d bytes could not be decoded", size(pl)))
        auto_trace("a report could not be decoded")
        return
    end
    counts["reports"] += 1
    for k: r.keys() st[k] = r[k] end
    st_ms = millis()
    check_command(r)
    if millis() - last_pub >= PUB_GAP_MS send_values() else pub_due = true end
end

# delta3_plus.py _update_from_station_report: the pack's voltage and current,
# from a 132-byte report of a Delta 3 Plus (product 79, detail 2) only
def got_station(pl)
    if size(pl) != 132 || pl[1] != 132 || pl[2] != 0 return end
    if pl[19] != 79 || pl[20] != 0 || pl[21] != 2 || pl[22] != 0 return end
    var mv = pl.get(57, 4)
    if pl[56] > 100 || mv < 30000 || mv > 60000 return end
    st["batt_v"] = mv / 1000.0
    st["batt_a"] = pl.geti(61, 4) / 1000.0
    st_ms = millis()
end

# the station asks for the time (35:01:52, no payload): commands.py answers
# with three packets, at most once in 30 s. The zone is the setting utc_offset_min,
# as hours and hundredths of an hour (-3.5 h is -3 and -50, as the reference
# writes it). Without a set clock nothing is sent.
def time_request(pl)
    counts["time_asks"] += 1
    if size(pl) != 0 || millis() - last_time < TIME_GAP_MS return end
    last_time = millis()
    var c = clock()
    if !c["valid"]
        note("--", "the station asked for the time; the WiCAN's clock is not set, not answered")
        return
    end
    var t = c["epoch"]
    var h = cfg["utc_offset_min"] / 60.0
    var u = bytes()
    wire.put_tag(u, 1, 0)
    wire.put_varint(u, t)
    var r = bytes()
    r.add(t, 4)
    r.add(int(h) & 0xFF, 1)
    r.add(int((h - int(h)) * 100) & 0xFF, 1)
    send_pkt(0x21, 0x0B, 0x01, 0x55, u, 0x13, "time", "the time (UTC) " + str(t))
    send_pkt(0x21, 0x35, 0x01, 0x52, r, 3, "time", "the time and zone " + r.tohex())
    send_pkt(0x21, 0x35, 0x01, 0x53, r, 3, "time", "the time check " + r.tohex())
end

def on_packet(k)
    var src = k["src"]
    var cs = k["set"]
    var ci = k["id"]
    var pl = k["pl"]
    var station = src == 0x03 && cs == 0x03 && ci == 0x2F
    if !station || counts["station"] % 12 == 0      # every 5 s: once a minute in the ring
        note("rx", pkt_text(src, k["dst"], cs, ci, ""), pl)
    end
    counts["packets"] += 1
    if src == 0x35 && cs == 0x35                # the login's answers
        if stage == "status"
            reached = "status"
            send_login()
        elif stage == "auth" && ci == 0x86
            if size(pl) == 1 && pl[0] == 0 return logged_in("the station accepted the login") end
            var c = size(pl) == 1 ? pl[0] : -1
            var why = REFUSALS.find(c)
            fail(why != nil ? why : "the station refused the login (code " + pl.tohex()
                                      + "): run ecoflow.trace and send the file", true)
        end
        return
    end
    if stage == "auth" logged_in("the station sent data") end
    if src == 0x02 && cs == 0xFE && ci == 0x15
        got_report(pl)
    elif station
        counts["station"] += 1
        got_station(pl)
    elif src == 0x35 && cs == 0x01 && ci == 0x52
        time_request(pl)
    end
end

def on_frame(ft, pl)
    if ft == 0                                  # a handshake step's answer
        if stage == "pubkey" && size(pl) >= 43 && pl[0] == 1 return got_pubkey(pl) end
        if stage == "keyinfo" && size(pl) >= 33 && pl[0] == 2 return got_keyinfo(pl) end
        note("rx", string.format("step %02X (%d bytes), not expected now, skipped",
                                 size(pl) > 0 ? pl[0] : 0, size(pl)))
        return
    end
    if key == nil || stage == "pubkey" || stage == "keyinfo"
        note("rx", string.format("a packet frame (%d bytes) before the session key, skipped",
                                 size(pl)))
        return
    end
    var k = E.parse(decrypt(pl))
    if type(k) == "string"
        counts["undecodable"] += 1
        undec += 1
        last_err = "a packet could not be read: " + k
        note("rx", string.format("not readable (%s): ", k), pl)
        auto_trace("a packet could not be read")
        if undec >= UNDEC_MAX
            log(string.format("%d packets in a row could not be read, connecting again",
                              undec))
            ble.disconnect()
            lost("session lost")
        end
        return
    end
    undec = 0
    on_packet(k)
end

# a stream subscription (firmware 1936): every notification in order; gap is
# true when some were dropped since the last one, so a half-built frame is
# thrown away and the reader waits for the next 5A 5A
def on_notify(data, gap)
    rx_ms = millis()
    if gap
        counts["gaps"] += 1
        note("--", string.format("notifications were dropped; %d bytes of a frame thrown away",
                                 size(reader.buf)))
        reader.reset()
    end
    var j = reader.junk
    var b = reader.bad
    for f: reader.feed(data)
        if link != "up" return end
        on_frame(f[0], f[1])
    end
    if reader.junk != j
        counts["junk"] += reader.junk - j
        counts["bad_crc"] += reader.bad - b
        note("--", string.format("%d bytes skipped (not a frame, or a wrong CRC)", reader.junk - j))
    end
end

# ---- commands -------------------------------------------------------------------

def refuse(name, why)
    log(string.format("%s refused: %s", name, why))
    return false
end

def can_command(name)
    if !cfg["commands"] return refuse(name, "turn on Allow commands, then restart the add-on") end
    if link != "up" || stage != "ok"
        return refuse(name, "not logged in to the station yet: wait for the log to say logged in")
    end
    if cmd != nil
        return refuse(name, "wait for the previous command (" + cmd["name"] + ") to finish")
    end
    return true
end

def done(c, ok, how)
    cmd = nil
    log(string.format("%s: %s (%s)", c["name"], ok ? "took" : "did not take", how))
    note("--", c["name"] + (ok ? ": took" : ": did not take"))
    if !ok
        counts["errors"] += 1
        last_err = c["name"] + " did not take"
        auto_trace("a command did not take")
    end
end

check_command = def (r)
    if cmd == nil || cmd["sent"] == 0 || !r.contains(cmd["key"]) return end
    if is_on(r[cmd["key"]]) == cmd["want"] done(cmd, true, "the next report says so") end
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

# ac_out, dc_out and usb_out: {on: true or false}
def set_out(name, field, k, a)
    var on = as_bool(a.find("on"))
    if on == nil return refuse(name, 'the action needs {"on": true} or {"on": false}') end
    if !can_command(name) return end
    var pl = E.config(field, on ? 1 : 0)
    log(string.format("%s: %s", name, on ? "on" : "off"))
    cmd = {"name": name, "key": k, "want": on, "tag": name, "sent": 0}
    send_pkt(0x20, 0x02, 0xFE, 0x11, pl, 0x13, name, name + " " + pl.tohex())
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

lost = def (why)
    if link == "down" return end
    set_link("down")
    counts["drops"] += 1
    note("--", "link down: " + why)
    tx = nil
    txq = []
    kp = nil
    key = nil
    iv = nil
    undec = 0
    reader.reset()
    if stage != "failed"
        stage = "idle"
        set_value("stage", "idle")
    end
    next_connect = millis() + backoff_ms
    backoff_ms = backoff_ms * 2 > 60000 ? 60000 : backoff_ms * 2
    if cmd != nil
        log(string.format("%s: the link ended before the station confirmed it",
                          cmd["name"]))
        cmd = nil
        counts["errors"] += 1
        auto_trace("the link ended during a command")
    end
end

def on_services(list, err, more)
    if link != "up" || stage != "services" return end
    if list == nil return fail("the station's services could not be read: " + str(err), false) end
    reached = "services"
    var seen = []
    for s: list
        var ch = {}
        for c: s["chars"] ch[c["uuid"]] = true end
        seen.push(s["uuid"])
        if ch.contains("0002") && ch.contains("0003")
            svc = s["uuid"] wchr = "0002" nchr = "0003"
        elif ch.contains("6e400002-b5a3-f393-e0a9-e50e24dcca9e") &&
             ch.contains("6e400003-b5a3-f393-e0a9-e50e24dcca9e")
            svc = s["uuid"]
            wchr = "6e400002-b5a3-f393-e0a9-e50e24dcca9e"
            nchr = "6e400003-b5a3-f393-e0a9-e50e24dcca9e"
        end
    end
    note("--", "services: " + seen.concat(" "))
    if svc == nil
        return fail("no EcoFlow characteristics (0002 and 0003, or Nordic UART)", false)
    end
    if !ble.subscribe(svc, nchr, on_notify, {"stream": true})
        return fail("the notify characteristic could not be subscribed to", false)
    end
    start_login()
end

def on_connect(ok, info)
    if link != "connecting" return end
    if !ok
        set_link("down")
        note("--", "connect failed: " + str(info["reason"]))
        log(string.format("no connection (%s), next try in %d s",
                          str(info["reason"]), backoff_ms / 1000))
        next_connect = millis() + backoff_ms
        backoff_ms = backoff_ms * 2 > 60000 ? 60000 : backoff_ms * 2
        return
    end
    set_link("up")
    counts["connects"] += 1
    mtu = info.find("mtu", 0)
    rx_ms = millis()
    note("--", "connected, mtu " + str(mtu))
    log(string.format("connected (mtu %d)", mtu))
    svc = nil
    reached = "none"
    set_stage("services")
    if !ble.services(on_services) fail("the services could not be asked for", false) end
end

def on_disconnect(reason)
    if link != "down" log(string.format("disconnected (%s)", reason)) end
    lost(reason)
end

def connect()
    if !ble.state()["enabled"] return end
    set_link("connecting")
    if stage == "failed" stage = "idle" end
    note("--", "connect")
    var go = ble.connect(addr, {"timeout_ms": 10000}, on_connect)   # addr may end in " random"
    if !go
        set_link("down")
        next_connect = millis() + backoff_ms
    end
end

def tick()
    var now = millis()
    if pub_due && now - last_pub >= PUB_GAP_MS send_values() end
    if link == "down"
        if now >= next_connect connect() end
        return
    end
    if link != "up" return end
    if tx != nil && now - tx[2] > STEP_MS tx_failed("no answer to the write in 10 s") end
    if stage != "ok"
        if link == "up" && now >= stage_until
            fail("no answer in 10 s: close the EcoFlow app, and check that the station is on "
                 + "and in range", false)
        end
        return
    end
    if cmd != nil && cmd["sent"] != 0 && now - cmd["sent"] >= CMD_MS
        var k = cmd["key"]
        var ok = st.contains(k) && is_on(st[k]) == cmd["want"]
        done(cmd, ok, ok ? "the station's last report says so" : "no report said so in 15 s")
    end
    if now - rx_ms >= QUIET_MS
        last_err = "no data from the station in 120 s"
        log("no data from the station in 120 s, connecting again")
        ble.disconnect()
        lost("quiet")
        return
    end
    if now >= next_poll && tx == nil && size(txq) == 0
        next_poll = now + POLL_MS
        send_pkt(0x21, 0x03, 0x03, 0x2F, bytes(), 3, "poll", nil)
    end
    if size(st) > 0 && now - last_pub >= REPUB_MS send_values() end
end

# for the tests (harness.call)
def read_trace()
    var b = sd.read("trace.txt")
    return b == nil ? nil : b.asstring()
end

def valid_addr(a)
    if size(a) < 17 return false end        # "aa:bb:cc:dd:ee:ff[ random]"
    for i: 0 .. 16
        var c = a[i]
        if i % 3 == 2
            if c != ":" return false end
        elif !((c >= "0" && c <= "9") || (c >= "a" && c <= "f"))
            return false
        end
    end
    return true
end

def start()
    cfg = settings()
    addr = string.tolower(cfg["addr"])
    on_action("ac_out", def (a) set_out("ac_out", 76, "ac", a) end)
    on_action("dc_out", def (a) set_out("dc_out", 18, "dc", a) end)
    on_action("usb_out", def (a) set_out("usb_out", 19, "usb", a) end)
    on_action("trace", act_trace)
    set_value("stage", "idle")
    var missing = !valid_addr(addr)
                  ? "the station's Bluetooth address (press Find device in the settings)"
                : size(cfg["serial"]) == 0 ? "the station's serial number (on its label)"
                : size(cfg["user_id"]) == 0 ? "your EcoFlow user id" : nil
    if missing != nil
        set_value("link", "not set up")
        log("setup missing: enter " + missing + ", then restart the add-on")
        return
    end
    if cfg["serial"][0 .. 3] != "P351"
        log("the serial number does not start with P351, so this may not be a Delta 3 Plus; "
            + "trying anyway")
    end
    log(string.format("serial number %s... (%d characters), EcoFlow user id set, commands %s",
                      cfg["serial"][0 .. 3], size(cfg["serial"]), cfg["commands"] ? "on" : "off"))
    set_link("down")
    ble.on_disconnect(on_disconnect)
    every(TICK_MS, tick)
end

start()
