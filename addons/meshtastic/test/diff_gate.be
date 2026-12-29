# meshtastic: gate.be against the C gate (mesh_link_auth.c + mesh_link_chal.c) on random DM
# sequences. Every step compares the verdict, the command, the reply text, how often the
# RNG was called, and the whole gate state. Runs only when the harness has the C oracle.

if !harness.has_oracle()
    return                              # a harness built without the C mesh_link
end

harness.source("chal.be")
var gate = harness.source("gate.be")

var U32 = 0xFFFFFFFF

def rep(s, n)
    var r = ""
    for i: 1 .. n r += s end
    return r
end
var ME = 0x22222222
var NODES = [0x11111111, 0x44444444, 0x55555555]   # allowed; the last has no key
var STRANGER = 0x33333333
var KEYS = [bytes(rep("aa", 32)), bytes(rep("bb", 32))]
var KEY_X = bytes(rep("cc", 32))
var NOW0 = 1796871730
var SEC = 1000000

# the scenario's own random numbers (not the gate's): xorshift32
var s_r = 1
def rnd(n)
    var x = s_r
    x ^= (x << 13) & U32
    x ^= x >> 17
    x ^= (x << 5) & U32
    s_r = x
    return x % n
end
def pick(l) return l[rnd(size(l))] end

# what the gate gets as its RNG: the oracle's xorshift32 from the same seed, counted
def gate_rng(seed)
    var r = {"x": seed, "calls": 0}
    r["fn"] = def ()
        var x = r["x"]
        x ^= (x << 13) & U32
        x ^= x >> 17
        x ^= (x << 5) & U32
        r["x"] = x
        r["calls"] += 1
        return x
    end
    return r
end

# the Berry state as the oracle's map, so one deep compare covers both
def chal_map(c)
    var slots = []
    for s: c.slot
        slots.push({"used": s.used, "issued_us": s.issued_us, "code": s.code & U32,
                    "lru": s.lru, "seq": s.seq, "cmd": s.cmd, "args": s.args})
    end
    return {"slot": slots, "tick": c.tick, "issued": c.issued, "replied": c.replied,
            "locked": c.locked, "notified": c.notified, "has_bad": c.has_bad,
            "open_ran": c.open_ran, "open_us": c.open_us, "reply_us": c.reply_us,
            "lock_until_us": c.lock_until_us, "last_bad_us": c.last_bad_us,
            "bad": c.bad, "level": c.level, "hist_n": c.hist_n,
            "hist_next": c.hist_next, "hist": c.hist}
end

def state_map(st)
    var seen = []
    for s: st.seen seen.push({"from": s.from & U32, "id": s.id & U32}) end
    var chal = []
    for c: st.chal chal.push(chal_map(c)) end
    return {"seen": seen, "seen_next": st.seen_next, "last_t": st.last_t,
            "boot_epoch": st.boot_epoch, "chal": chal}
end

# the first difference as a path, or nil; the path is built only on a difference
def diff(a, b)
    if isinstance(a, map) && isinstance(b, map)
        if size(a) != size(b) return ": " + str(a.keys()) + " vs " + str(b.keys()) end
        for k: a.keys()
            if !b.contains(k) return "." + k + " missing in C" end
            var d = diff(a[k], b[k])
            if d != nil return "." + k + d end
        end
        return nil
    end
    if isinstance(a, list) && isinstance(b, list)
        if size(a) != size(b) return ": " + str(size(a)) + " items vs " + str(size(b)) end
        var i = 0
        while i < size(a)
            var d = diff(a[i], b[i])
            if d != nil return "[" + str(i) + "]" + d end
            i += 1
        end
        return nil
    end
    if a == b return nil end
    return ": Berry " + str(a) + ", C " + str(b)
end

# ---- one random DM -----------------------------------------------------------

var WORDS = ["S", "status", "ping", " PING ", "LOCK", "lock", "UNLOCK", "START", "start",
             "STOP", "FOO", "lo-ck", "Lock", "status now"]

def epoch_word(sc)
    var now = sc["now"]
    var d = pick([0, -1, -5, 3, 30, -170, -179, -181, -200, -900, -3000, 100, 2, -86400,
                  59, 61, 181, 200, 1000])
    if rnd(10) == 0 return str(sc["boot_epoch"] - 1 - rnd(30)) end   # before boot
    if rnd(20) == 0 return str(rnd(999999999)) end                 # 9 digits, way off
    return str(now + d)
end

def code_word(sc)
    var c = sc["code"]
    if c == nil || rnd(4) == 0 c = rnd(1000000) end
    if rnd(10) == 0 return str(c) end                              # no zero padding
    import string
    return string.format("%06d", c)
end

def text(sc)
    var k = rnd(20)
    if k < 5 return pick(WORDS) end
    if k < 9 return pick(["LOCK", "unlock", "start", "STOP"]) + " " + epoch_word(sc) end
    if k < 11 return "START " + pick(["10", "10 min", "x"]) + " " + epoch_word(sc) end
    if k < 14
        var w = (sc["cmd"] != nil && rnd(3) > 0) ? sc["cmd"] : pick(["LOCK", "START", "S"])
        return w + (size(sc["args"]) && rnd(2) ? " " + sc["args"] : "") + " " + code_word(sc)
    end
    if k < 16 return code_word(sc) end                             # a bare code
    if k == 16 return "" end
    if k == 17 return "LOCK " + rep("x", (rnd(80)) + 1) end            # long args
    if k == 18 return rep("A", (rnd(30)) + 1) end                     # long word
    return pick(["  ", "123", "lock  " + epoch_word(sc) + "  ", "LOCK\tx", "12345678901"])
end

def payload(sc)
    var t = bytes().fromstring(text(sc))
    var k = rnd(40)
    if k == 0 t = t + bytes("00") + bytes().fromstring("LOCK")     # a NUL in the text
    elif k == 1 t = t + bytes("c3a9")                               # UTF-8
    elif k == 2 t = bytes().fromstring(rep("x", (190 + rnd(30))))       # near the cap
    end
    return t
end

def packet(sc)
    var who = rnd(10)
    var from
    if who < 4 from = NODES[0]
    elif who < 6 from = NODES[1]
    elif who < 8 from = NODES[2]
    else from = STRANGER
    end
    var key = nil
    var k = rnd(10)
    if k < 7
        if from == NODES[0] key = KEYS[0]
        elif from == NODES[1] key = KEYS[1]
        else key = KEY_X
        end
    elif k < 8 key = KEY_X
    elif k < 9 key = KEYS[rnd(2)]
    end                                                             # else not PKI
    var id = (rnd(5) == 0) ? sc["last_id"] : rnd(24) + 1
    sc["last_id"] = id
    var to = (rnd(20) == 0) ? pick([0xFFFFFFFF, STRANGER, 0]) : ME
    var p = {"from": from, "to": to, "id": id, "channel": rnd(3) == 0 ? 1 : 0,
             "decoded": rnd(30) != 0, "portnum": rnd(30) == 0 ? 67 : 1,
             "want_ack": rnd(2) == 1, "payload": payload(sc), "pki": key != nil,
             "pubkey": key != nil ? key.copy() : nil}
    if rnd(30) == 0 p["pubkey"] = bytes(rep("aa", 16)) end             # a short key
    return p
end

def advance(sc)
    var d = pick([0, 1000, SEC, 5 * SEC, 19 * SEC, 21 * SEC, 30 * SEC, 61 * SEC,
                  119 * SEC, 121 * SEC, 300 * SEC, 601 * SEC, 3600 * SEC,
                  86401 * SEC])
    # a slow run stays near its start, where a time before boot is still in the window
    if sc["slow"] d = pick([0, 1000, SEC / 2, SEC]) end
    if rnd(4) == 0 d = 0
    elif rnd(2) == 0 d = d / 4
    end
    sc["now_us"] += d
    sc["now"] = sc["boot"] + sc["now_us"] / SEC
end

# ---- a run -------------------------------------------------------------------

def one_run(seed, steps)
    s_r = seed
    var rr = rnd(4) != 0
    var pki = rnd(4) != 0
    var win = pick([60, 180, 900])
    var opens = pick(["S,STATUS,PING", "S, STATUS,ping", "PING", ""])
    var cmds = pick(["LOCK,UNLOCK,START,STOP", "LOCK,START", "lock, start ,stop"])
    var n_allow = rnd(3) + 1

    var allow_c = []
    var cfg = gate.cfg()
    for i: 0 .. n_allow - 1
        var key = (i < 2) ? KEYS[i] : nil
        cfg.allow.push(gate.sender("u" + str(i), NODES[i], key))
        var a = {"name": "u" + str(i), "node": NODES[i]}
        if key != nil a["key"] = key end
        allow_c.push(a)
    end
    cfg.require_pki = pki
    cfg.window_s = win
    cfg.open_cmds = opens
    cfg.commands = cmds
    var st = gate.state()
    var boot = NOW0 - 50000
    var start_us = 1000 * SEC + rnd(1000) * SEC
    # the first valid clock: near the start, so a time before it can still be in the window
    st.boot_epoch = (rnd(3) == 0) ? 0 : boot + start_us / SEC - rnd(60)
    var gseed = seed * 7 + 1
    var r = gate_rng(gseed)
    var h = harness.ml_gate_new({"allow": allow_c, "require_pki": pki, "window_s": win,
                                 "open_cmds": opens, "commands": cmds,
                                 "reply_refusals": rr, "seed": gseed,
                                 "boot_epoch": st.boot_epoch})

    var sc = {"now_us": start_us, "boot": boot, "boot_epoch": st.boot_epoch,
              "code": nil, "cmd": nil, "args": "", "last_id": 1,
              "slow": seed % 4 == 0}
    sc["now"] = sc["boot"] + sc["now_us"] / SEC
    var counts = {}
    for n: 1 .. steps
        advance(sc)
        var p = packet(sc)
        var valid = rnd(12) != 0
        var now = valid ? sc["now"] : pick([0, 12345])
        var my = (rnd(40) == 0) ? 0 : ME
        var where = "seed " + str(seed) + " step " + str(n) + " '" +
                    p["payload"].asstring() + "'"

        var b0 = r["calls"]
        var res = gate.check(cfg, st, p, my, now, valid, sc["now_us"], r["fn"])
        var v = res[0]
        var c = res[1]
        var o = harness.ml_gate_check(h, p, my, now, valid, sc["now_us"])

        harness.eq(v, o["verdict"], where + " verdict")
        harness.eq(gate.verdict_word(v), o["word"], where + " word")
        harness.eq(c.cmd, o["cmd"], where + " cmd")
        harness.eq(c.args, o["args"], where + " args")
        harness.eq(c.t, o["t"], where + " t")
        harness.eq(c.sender, o["sender"], where + " sender")
        harness.eq(c.code & U32, o["code"], where + " code")
        harness.eq(gate.reply_text(v, rr, c, 201), o["reply"], where + " reply")
        harness.eq(r["calls"] - b0, o["rng_calls"], where + " rng calls")
        var d = diff(state_map(st), harness.ml_gate_state(h))
        if d != nil harness.fail(where + " state" + d) end

        counts[v] = counts.find(v, 0) + 1
        if v == "challenge"
            sc["code"] = c.code
            sc["cmd"] = c.cmd
            sc["args"] = c.args
        end
    end
    harness.ml_gate_free(h)
    return counts
end

def test_random_sequences()
    var total = {}
    for seed: 1 .. 24
        var c = one_run(seed, 300)
        for k: c.keys() total[k] = total.find(k, 0) + c[k] end
    end
    # the generator must reach every verdict, or the comparison proves little
    for v: ["accept", "ignore", "stranger", "not_pki", "key", "format", "unknown_cmd",
            "no_clock", "stale", "future", "before_boot", "replay", "challenge",
            "chal_limit", "bad_code", "locked", "lock_notice"]
        harness.ok(total.find(v, 0) > 0, "verdict never reached: " + v)
    end
end

test_random_sequences()
