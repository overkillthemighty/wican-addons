# meshtastic: tests of gate.be, ported case by case from mesh_link/host_test/main/test_auth.c
# (volt-build meatpi-components 948d020), 2026-12-27.

harness.source("chal.be")
var gate = harness.source("gate.be")

var ME = 0x2c3d4e5f
var USER = 0x1a2b3c9c
var HA = 0x3e4f5038
var NOW = 1796871730
var SEC = 1000000
var KEY_J = bytes("5e1f2a7c01020304000000000000000000000000000000000000000000000000")
var KEY_X = bytes("1122000000000000000000000000000000000000000000000000000000000000")

var s_cfg
var s_st
var s_cmd
var s_now_us = 0

def setup()
    s_cfg = gate.cfg()
    s_cfg.allow.push(gate.sender("user", USER, KEY_J))
    s_cfg.allow.push(gate.sender("ha", HA, nil))          # no pinned key
    s_cfg.n_allow = 2
    s_cfg.require_pki = true
    s_cfg.window_s = 180
    s_cfg.open_cmds = "S, STATUS,ping"
    s_cfg.commands = "LOCK,UNLOCK,START,STOP"
    s_st = gate.state()
end

# a decoded text DM; pki with `key` when key != nil
def dm(from, id, key, text)
    var p = {"from": from, "to": ME, "id": id, "decoded": true, "portnum": 1,
             "payload": bytes().fromstring(text), "pki": false, "pubkey": nil}
    if key != nil
        p["pki"] = true
        p["pubkey"] = key.copy()
    end
    return p
end

def run(p, my_node, now, clock_valid, now_us)
    var r = gate.check(s_cfg, s_st, p, my_node, now, clock_valid, now_us, nil)
    s_cmd = r[1]
    return r[0]
end

# every call is 25 s after the last: the reply gap and the open-word gap never hide what
# these tests look at
def check(p)
    s_now_us += 25 * SEC
    return run(p, ME, NOW, true, s_now_us)
end

def test_accept_timed_and_args()
    var w = "test_accept_timed_and_args"
    setup()
    harness.eq(check(dm(USER, 1, KEY_J, "lock 1796871725")), "accept", w)
    harness.eq(s_cmd.cmd, "LOCK", w)
    harness.eq(s_cmd.args, "", w)
    harness.eq(s_cmd.t, 1796871725, w)
    harness.eq(s_cmd.sender, 0, w)
    harness.eq(check(dm(USER, 2, KEY_J, "  START  10  min 1796871726 ")), "accept", w)
    harness.eq(s_cmd.cmd, "START", w)
    harness.eq(s_cmd.args, "10 min", w)
    # the sender with no pinned key: any key, but PKI
    harness.eq(check(dm(HA, 3, KEY_X, "STOP 1796871700")), "accept", w)
    harness.eq(s_cmd.sender, 1, w)
end

def test_open_commands_need_no_time()
    var w = "test_open_commands_need_no_time"
    setup()
    harness.eq(check(dm(USER, 10, KEY_J, "status")), "accept", w)
    harness.eq(s_cmd.cmd, "STATUS", w)
    harness.eq(check(dm(USER, 11, KEY_J, "PING")), "accept", w)
    # open works without a clock; the same packet twice is a replay
    harness.eq(run(dm(USER, 12, KEY_J, "s"), ME, 0, false, s_now_us + 30 * SEC), "accept", w)
    harness.eq(check(dm(USER, 12, KEY_J, "s")), "replay", w)
end

def test_not_for_us_is_ignored()
    var w = "test_not_for_us_is_ignored"
    setup()
    var p = dm(USER, 1, KEY_J, "LOCK 1796871725")
    p["to"] = 0xFFFFFFFF
    harness.eq(check(p), "ignore", w)
    p["to"] = ME
    p["portnum"] = 5                                     # ML_PORT_ROUTING
    harness.eq(check(p), "ignore", w)
    p["portnum"] = 1
    p["decoded"] = false
    harness.eq(check(p), "ignore", w)
    p["decoded"] = true
    p["from"] = ME
    harness.eq(check(p), "ignore", w)
    harness.eq(run(dm(USER, 1, KEY_J, "S"), 0, NOW, true, 0), "ignore", w)
end

def test_sender_and_key_gate()
    var w = "test_sender_and_key_gate"
    setup()
    harness.eq(check(dm(0x12345678, 1, KEY_J, "S")), "stranger", w)
    harness.eq(s_cmd.sender, -1, w)
    harness.eq(check(dm(USER, 2, nil, "S")), "not_pki", w)
    harness.eq(check(dm(USER, 3, KEY_X, "S")), "key", w)
    harness.eq(check(dm(HA, 4, nil, "S")), "not_pki", w)
    # PKI not required: an unpinned sender may use the channel; a pinned one still
    # needs its key
    s_cfg.require_pki = false
    harness.eq(check(dm(HA, 5, nil, "S")), "accept", w)
    harness.eq(check(dm(USER, 6, nil, "S")), "not_pki", w)
    # a short key never matches
    s_cfg.require_pki = true
    var p = dm(USER, 7, KEY_J, "S")
    p["pubkey"] = KEY_J[0 .. 30]
    harness.eq(check(p), "key", w)
end

def test_format_and_unknown()
    var w = "test_format_and_unknown"
    setup()
    # a timed word without a time is a challenge request now
    harness.eq(check(dm(USER, 1, KEY_J, "LOCK")), "challenge", w)
    harness.eq(check(dm(USER, 2, KEY_J, "   ")), "format", w)
    harness.eq(check(dm(USER, 3, KEY_J, "LO-CK 1796871725")), "format", w)
    harness.eq(check(dm(USER, 4, KEY_J, "ABCDEFGHIJKLMNOP 1796871725")), "format", w)
    # a short number is an argument, not a time
    harness.eq(check(dm(HA, 5, KEY_X, "START 10")), "challenge", w)
    harness.eq(s_cmd.args, "10", w)
    harness.eq(check(dm(USER, 6, KEY_J, "HORN 1796871725")), "unknown_cmd", w)
    s_cfg.commands = ""                                   # any word
    harness.eq(check(dm(USER, 7, KEY_J, "HORN 1796871725")), "accept", w)
end

def test_time_window()
    var w = "test_time_window"
    setup()
    harness.eq(run(dm(USER, 1, KEY_J, "LOCK 1796871725"), ME, NOW, false, 0), "no_clock", w)
    harness.eq(check(dm(USER, 2, KEY_J, "LOCK " + str(NOW - 181))), "stale", w)
    harness.eq(check(dm(USER, 3, KEY_J, "LOCK " + str(NOW + 181))), "future", w)
    harness.eq(check(dm(USER, 4, KEY_J, "LOCK " + str(NOW - 180))), "accept", w)
    harness.eq(check(dm(USER, 5, KEY_J, "LOCK " + str(NOW + 180))), "accept", w)
end

def test_before_boot_and_replay()
    var w = "test_before_boot_and_replay"
    setup()
    s_st.boot_epoch = NOW - 10
    harness.eq(check(dm(USER, 1, KEY_J, "LOCK " + str(NOW - 20))), "before_boot", w)
    var t = "LOCK " + str(NOW - 5)
    harness.eq(check(dm(USER, 2, KEY_J, t)), "accept", w)
    # the same packet again (same id)
    harness.eq(check(dm(USER, 2, KEY_J, t)), "replay", w)
    # an older time under a new id
    harness.eq(check(dm(USER, 3, KEY_J, "UNLOCK " + str(NOW - 6))), "replay", w)
    # the same second under a new id is refused too; the next second passes; times are
    # per sender
    harness.eq(check(dm(USER, 4, KEY_J, "UNLOCK " + str(NOW - 5))), "replay", w)
    harness.eq(check(dm(USER, 5, KEY_J, "UNLOCK " + str(NOW - 4))), "accept", w)
    harness.eq(check(dm(HA, 6, KEY_X, "LOCK " + str(NOW - 6))), "accept", w)
end

def test_replay_after_ring_eviction()
    var w = "test_replay_after_ring_eviction"
    setup()
    var t = "LOCK " + str(NOW - 30)
    harness.eq(check(dm(USER, 777, KEY_J, t)), "accept", w)
    for id: 1000 .. 1000 + gate.SEEN_MAX - 1
        harness.eq(check(dm(HA, id, KEY_X, "S")), "accept", w)
    end
    harness.eq(check(dm(USER, 777, KEY_J, t)), "replay", w)
end

def test_cut_commands_are_refused()
    var w = "test_cut_commands_are_refused"
    setup()
    s_cfg.commands = ""
    # args of 48 characters (one over)
    harness.eq(check(dm(USER, 1, KEY_J, "ECHO " + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        + " 1796871725")), "format", w)
    # 47 characters fit
    harness.eq(check(dm(USER, 2, KEY_J, "ECHO " + "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                        + " 1796871725")), "accept", w)
    # 25 words
    harness.eq(check(dm(USER, 3, KEY_J, "E a b c d e f g h i j k l m n o p q r "
                                        "s t u v w 1796871726")), "format", w)
    # over 200 bytes
    var b = bytes()
    b.add(0x45, 1)
    b.add(0x20, 1)
    for i: 2 .. 200 b.add(0x78, 1) end
    var p = dm(USER, 4, KEY_J, "")
    p["payload"] = b
    harness.eq(size(b), 201, w)
    harness.eq(check(p), "format", w)
end

def test_seen_ring_wraps()
    var w = "test_seen_ring_wraps"
    setup()
    for id: 100 .. 100 + gate.SEEN_MAX - 1
        harness.eq(check(dm(USER, id, KEY_J, "S")), "accept", w)
    end
    harness.eq(check(dm(USER, 100, KEY_J, "S")), "replay", w)
    harness.eq(check(dm(USER, 200, KEY_J, "S")), "accept", w)
    # 100 fell out of the ring
    harness.eq(check(dm(USER, 100, KEY_J, "S")), "accept", w)
end

def test_parse_node_key_and_words()
    var w = "test_parse_node_key_and_words"
    harness.eq(gate.parse_node("!1a2b3c9c"), USER, w)
    harness.ok(gate.parse_node("!1A2B3C9C") != nil, w)
    harness.eq(gate.parse_node("439041180"), USER, w)
    for s: ["!", "!123456789", "!12g4", "abc", "0", "!ffffffff", "4294967296", ""]
        harness.eq(gate.parse_node(s), nil, w + " " + s)
    end
    harness.eq(gate.parse_node(nil), nil, w)

    var HEX = "5e1f2a7c3b9d4e608172a3b4c5d6e7f80912a3b4c5d6e7f8091a2b3c4d5e6f0a"
    var k = gate.parse_key(HEX)
    harness.ok(k != nil, w)
    harness.eq(k[0], 0x5e, w)
    harness.eq(k[31], 0x0a, w)
    harness.eq(gate.parse_key("95ac"), nil, w)
    harness.eq(gate.parse_key("zzac9535640a60525a03e3a12e4f6e7f"
                              "0912a3b4c5d6e7f8091a2b3c4d5e6f0a"), nil, w)
    # the same key as the Meshtastic app shows it (base64)
    var h = gate.parse_key(HEX)
    harness.ok(gate.parse_key("Xh8qfDudTmCBcqO0xdbn+AkSo7TF1uf4CRorPE1ebwo=") == h, w)
    harness.ok(gate.parse_key("Xh8qfDudTmCBcqO0xdbn+AkSo7TF1uf4CRorPE1ebwo") == h, w)
    harness.ok(gate.parse_key(" Xh8qfDudTmCBcqO0xdbn-AkSo7TF1uf4CRorPE1ebwo= ") == h, w)
    harness.ok(gate.parse_key(" " + HEX + " ") == h, w)
    # wrong length, a bad character, non-zero padding bits, '=' elsewhere
    harness.eq(gate.parse_key("Xh8qfDudTmCBcqO0xdbn+AkSo7TF1uf4CRorPE1ebw="), nil, w)
    harness.eq(gate.parse_key("Xh8qfDudTmCBcqO0xdbn*AkSo7TF1uf4CRorPE1ebwo="), nil, w)
    harness.eq(gate.parse_key("Xh8qfDudTmCBcqO0xdbn+AkSo7TF1uf4CRorPE1ebwp="), nil, w)
    harness.eq(gate.parse_key("Xh8qfDudTmCBcqO0xdbn+AkSo7TF1uf4CRorPE1eb=o="), nil, w)
    harness.eq(gate.parse_key(""), nil, w)
    harness.eq(gate.parse_key("   "), nil, w)

    harness.eq(gate.node_str(USER), "!1a2b3c9c", w)

    for v: ["accept", "ignore", "stranger", "not_pki", "key", "format", "unknown_cmd",
            "no_clock", "stale", "future", "before_boot", "replay", "challenge",
            "chal_limit", "bad_code", "locked", "lock_notice"]
        harness.ok(gate.verdict_word(v) != "?", w + " " + v)
    end
end

# Not in the C tests: what the C does on its byte-wise edges, pinned here so a change
# shows up before the differential test runs.
def test_parity_extras()
    var w = "test_parity_extras (not a C test)"
    setup()
    # a FORMAT keeps the part of the word read so far, and the reply names it
    harness.eq(check(dm(USER, 1, KEY_J, "lo-ck 1")), "format", w)
    harness.eq(s_cmd.cmd, "LO", w)
    harness.eq(gate.reply_text("format", true, s_cmd, 201),
               "LO refused: could not read the command", w)
    # a word of 16 bytes is never copied
    harness.eq(check(dm(USER, 2, KEY_J, "ABCDEFGHIJKLMNOP")), "format", w)
    harness.eq(s_cmd.cmd, "", w)
    # args too long: the word and the epoch were already taken
    s_cfg.commands = ""
    harness.eq(check(dm(USER, 3, KEY_J, "ECHO b "
                        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa 1796871725")),
               "format", w)
    harness.eq(s_cmd.cmd, "ECHO", w)
    harness.eq(s_cmd.t, 1796871725, w)
    harness.eq(s_cmd.args, "b", w)
    s_cfg.commands = "LOCK,UNLOCK,START,STOP"
    # an all-zero epoch is t = 0: the challenge path, the token gone
    harness.eq(check(dm(USER, 4, KEY_J, "lock 000000000")), "challenge", w)
    harness.eq(s_cmd.args, "", w)
    # tabs and CR separate words (C isspace)
    harness.eq(check(dm(USER, 5, KEY_J, "lock\t\r" + str(NOW))), "accept", w)
    # a NUL inside the args ends them, as the C string does
    var p = dm(USER, 6, KEY_J, "")
    p["payload"] = bytes().fromstring("start a") + bytes("00") + bytes().fromstring("b")
    harness.eq(check(p), "challenge", w)
    harness.eq(s_cmd.args, "a", w)
    # a non-ASCII byte is not a word character
    p = dm(USER, 7, KEY_J, "")
    p["payload"] = bytes("C3A9")
    harness.eq(check(p), "format", w)
    harness.eq(s_cmd.cmd, "", w)
end

test_accept_timed_and_args()
test_open_commands_need_no_time()
test_not_for_us_is_ignored()
test_sender_and_key_gate()
test_format_and_unknown()
test_time_window()
test_before_boot_and_replay()
test_replay_after_ring_eviction()
test_cut_commands_are_refused()
test_seen_ring_wraps()
test_parse_node_key_and_words()
test_parity_extras()
