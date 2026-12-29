# meshtastic: tests of chal.be (through gate.be, as in the C), ported case by case from
# mesh_link/host_test/main/test_chal.c, test_chal2.c and test_chal.h (volt-build
# meatpi-components 948d020), 2026-12-27. test_utf8_cut tests ml_utf8_cut, which is not
# part of chal or gate, and is not here.

var chal = harness.source("chal.be")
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
var s_pkt
var s_id = 100
var s_next_rand = 0
var s_seq = []
var s_seq_i = 0

def fake_rng()
    var n = size(s_seq)
    if n > 0
        var i = (s_seq_i < n) ? s_seq_i : n - 1
        if s_seq_i < n s_seq_i += 1 end
        return s_seq[i]
    end
    return s_next_rand
end

def chal_setup()
    s_cfg = gate.cfg()
    s_cfg.allow.push(gate.sender("user", USER, KEY_J))
    s_cfg.allow.push(gate.sender("ha", HA, nil))
    s_cfg.n_allow = 2
    s_cfg.require_pki = true
    s_cfg.window_s = 180
    s_cfg.open_cmds = "S, STATUS,ping,OPEN"
    s_cfg.commands = "LOCK,UNLOCK,START,STOP,ECHO"
    s_st = gate.state()
    s_next_rand = 482193
    s_seq = []
    s_seq_i = 0
    s_id = 100
end

def make_dm(from, key, text)
    s_id += 1
    s_pkt = {"from": from, "to": ME, "id": s_id, "decoded": true, "portnum": 1,
             "payload": bytes().fromstring(text), "pki": false, "pubkey": nil}
    if key != nil
        s_pkt["pki"] = true
        s_pkt["pubkey"] = key.copy()
    end
end

def run_pkt(clock_ok, at_us)
    var r = gate.check(s_cfg, s_st, s_pkt, ME, NOW, clock_ok, at_us, fake_rng)
    s_cmd = r[1]
    return r[0]
end

def send_dm(from, key, text, at_us)
    make_dm(from, key, text)
    return run_pkt(true, at_us)
end

def user(text, at_us) return send_dm(USER, KEY_J, text, at_us) end

def is_locked(v) return v == "locked" || v == "lock_notice" end

def reply(v, refusals, cap) return gate.reply_text(v, refusals, s_cmd, cap) end

# ---- test_chal.c ----

def test_challenge_issued_and_reply_text()
    var w = "test_challenge_issued_and_reply_text"
    chal_setup()
    harness.eq(user("lock", 5 * SEC), "challenge", w)
    harness.eq(s_cmd.cmd, "LOCK", w)
    harness.eq(s_cmd.code, 482193, w)
    harness.eq(s_cmd.t, 0, w)
    harness.eq(reply("challenge", false, 64), "LOCK 482193", w)
    s_next_rand = 7                                       # leading zeros are kept
    harness.eq(send_dm(HA, KEY_X, "unlock", 5 * SEC), "challenge", w)
    harness.eq(reply("challenge", false, 64), "UNLOCK 000007", w)
    s_next_rand = 4000123456                              # 6 digits from any 32 bits
    harness.eq(user("start", 40 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 123456, w)
    harness.eq(gate.verdict_word("locked"), "locked", w)
    harness.eq(gate.verdict_word("challenge"), "challenge", w)
end

def test_challenge_needs_no_wall_clock()
    var w = "test_challenge_needs_no_wall_clock"
    chal_setup()
    make_dm(USER, KEY_J, "lock")
    harness.eq(run_pkt(false, 0), "challenge", w)
    make_dm(USER, KEY_J, "lock 482193")
    harness.eq(run_pkt(false, 10 * SEC), "accept", w)
    harness.eq(s_cmd.t, 0, w)
end

def test_correct_code_accepted_once()
    var w = "test_correct_code_accepted_once"
    chal_setup()
    harness.eq(user("lock", 1 * SEC), "challenge", w)
    harness.eq(user("Lock 482193", 9 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "LOCK", w)
    harness.eq(s_cmd.args, "", w)
    harness.eq(s_cmd.t, 0, w)
    harness.eq(s_cmd.sender, 0, w)
    # used: a replay of the same answer under a fresh packet id is bad
    harness.eq(user("lock 482193", 10 * SEC), "bad_code", w)
end

def test_bad_answer_keeps_the_pending_code()
    var w = "test_bad_answer_keeps_the_pending_code"
    chal_setup()
    harness.eq(user("lock", 1 * SEC), "challenge", w)
    # a replayed old answer 21 s later: bad, reply text, but no harm
    harness.eq(user("lock 111111", 22 * SEC), "bad_code", w)
    harness.eq(reply("bad_code", true, 64),
               "LOCK refused: wrong or old code, send the word for a new code", w)
    harness.eq(reply("bad_code", false, 64), nil, w)
    harness.eq(gate.verdict_word("bad_code"), "bad_code", w)
    # the owner's live code still works
    harness.eq(user("lock 482193", 43 * SEC), "accept", w)
    # a code with nothing pending (6 digits) is an answer attempt
    chal_setup()
    harness.eq(user("lock 482193", 3 * SEC), "bad_code", w)
end

def test_expiry()
    var w = "test_expiry"
    chal_setup()
    harness.eq(user("lock", 10 * SEC), "challenge", w)
    harness.eq(user("lock 482193", 10 * SEC + 120 * SEC), "accept", w)
    chal_setup()
    harness.eq(user("lock", 10 * SEC), "challenge", w)
    harness.eq(user("lock 482193", 10 * SEC + 121 * SEC), "bad_code", w)
end

def test_code_bound_to_word_and_args()
    var w = "test_code_bound_to_word_and_args"
    chal_setup()
    harness.eq(user("lock", 1 * SEC), "challenge", w)
    harness.eq(user("unlock 482193", 22 * SEC), "bad_code", w)
    chal_setup()
    harness.eq(user("echo hello", 1 * SEC), "challenge", w)
    harness.eq(s_cmd.args, "hello", w)
    harness.eq(user("echo hullo 482193", 22 * SEC), "bad_code", w)
    harness.eq(user("echo 482193", 43 * SEC), "bad_code", w)
    # neither spent the code
    harness.eq(user("echo   hello   482193", 64 * SEC), "accept", w)
    harness.eq(s_cmd.args, "hello", w)
    chal_setup()                                          # args added
    harness.eq(user("echo", 1 * SEC), "challenge", w)
    harness.eq(user("echo hello 482193", 22 * SEC), "bad_code", w)
end

def test_reply_gap_and_resend()
    var w = "test_reply_gap_and_resend"
    chal_setup()
    harness.eq(user("lock", 100 * SEC), "challenge", w)
    harness.eq(user("lock", 119 * SEC), "chal_limit", w)
    harness.eq(user("unlock", 119 * SEC), "chal_limit", w)
    harness.eq(gate.verdict_word("chal_limit"), "rate_limited", w)
    harness.eq(reply("chal_limit", true, 8), nil, w)
    # after the gap, the same request re-sends the SAME code
    harness.eq(user("lock", 120 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482193, w)
    harness.eq(user("lock", 121 * SEC), "chal_limit", w)
    # a different word, after the gap, gets a new code
    harness.eq(user("unlock", 140 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)
    # the LOCK code is a slot of its own: it lives on
    harness.eq(user("lock 482193", 161 * SEC), "accept", w)
end

def test_other_args_replace_only_after_the_gap()
    var w = "test_other_args_replace_only_after_the_gap"
    chal_setup()
    harness.eq(user("echo a", 100 * SEC), "challenge", w)
    harness.eq(user("echo b", 110 * SEC), "chal_limit", w)
    harness.eq(user("echo a 482194", 121 * SEC), "bad_code", w)
    harness.eq(user("echo b", 142 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)
    harness.eq(user("echo a 482193", 163 * SEC), "bad_code", w)
end

def test_accepted_answer_clears_the_gap()
    var w = "test_accepted_answer_clears_the_gap"
    chal_setup()                                          # lock, code, answer, unlock
    harness.eq(user("lock", 100 * SEC), "challenge", w)
    harness.eq(user("lock 482193", 103 * SEC), "accept", w)
    harness.eq(user("unlock", 105 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)                     # never a recent code
    harness.eq(user("unlock 482194", 107 * SEC), "accept", w)
    chal_setup()                                          # a wrong answer does not
    harness.eq(user("lock", 100 * SEC), "challenge", w)
    harness.eq(user("lock 111111", 103 * SEC), "chal_limit", w)
    harness.eq(user("unlock", 105 * SEC), "chal_limit", w)
end

def test_senders_are_independent()
    var w = "test_senders_are_independent"
    chal_setup()
    harness.eq(user("lock", 1 * SEC), "challenge", w)
    s_next_rand = 999999
    harness.eq(send_dm(HA, KEY_X, "lock", 2 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 999999, w)
    harness.eq(s_cmd.sender, 1, w)
    harness.eq(user("lock 999999", 22 * SEC), "bad_code", w)
    harness.eq(send_dm(HA, KEY_X, "lock 999999", 23 * SEC), "accept", w)
    harness.eq(user("lock 482193", 24 * SEC), "accept", w)
end

def test_flood_gets_one_reply_per_gap()
    var w = "test_flood_gets_one_reply_per_gap"
    var replies = 0
    chal_setup()
    # 100 replayed requests and bad answers inside 19.9 s
    for i: 0 .. 99
        var v = (i % 2) ? user("lock", i * SEC / 5) : user("lock 123456", i * SEC / 5)
        if v == "challenge" || v == "bad_code" replies += 1 end
    end
    harness.eq(replies, 1, w)
    chal_setup()                                          # requests only
    replies = 0
    for i: 0 .. 99
        if user("lock", i * SEC / 5) == "challenge" replies += 1 end
    end
    harness.eq(replies, 1, w)
end

def test_codes_are_six_digits_and_never_repeat()
    var w = "test_codes_are_six_digits_and_never_repeat"
    chal_setup()
    s_next_rand = 0
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(s_cmd.code, 0, w)
    chal_setup()
    s_next_rand = 1000000 + 5                             # % 10^6
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(s_cmd.code, 5, w)
    # a draw that clashes is re-drawn
    chal_setup()
    s_seq = [5, 5, 9]
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(s_cmd.code, 5, w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 9, w)
    # a stuck RNG: 40 codes, none equal to any of the 16 before it
    chal_setup()
    var seen = []
    for i: 0 .. 39
        harness.eq(user("lock", i * 130 * SEC), "challenge", w)
        seen.push(s_cmd.code)
        for k: (i > 16 ? i - 16 : 0) .. i - 1
            harness.ok(seen[k] != seen[i], w)
        end
    end
end

def test_token_table()
    var w = "test_token_table"
    # no code pending: only exactly 6 digits is an answer attempt
    for t: [["start 10", "10"], ["start 1500", "1500"], ["start 12345", "12345"],
            ["start 1234567", "1234567"], ["echo 12345678", "12345678"],
            ["echo 1234567890123", "1234567890123"]]
        chal_setup()
        harness.eq(user(t[0], 1 * SEC), "challenge", w + " " + t[0])
        harness.eq(s_cmd.args, t[1], w)
    end
    chal_setup()
    harness.eq(user("start 123456", 1 * SEC), "bad_code", w)
    chal_setup()
    harness.eq(user("echo hi 123456", 1 * SEC), "bad_code", w)
    # a code pending for the word, with args: 1..8 digits after the same args are an
    # answer (bad, uncounted)
    for t: ["echo hello 1", "echo hello 12", "echo hello 1500", "echo hello 12345",
            "echo hello 1234567", "echo hello 12345678"]
        chal_setup()
        harness.eq(user("echo hello", 0), "challenge", w)
        harness.eq(user(t, 21 * SEC), "bad_code", w + " " + t)
    end
    # a code pending WITHOUT args: START then START 10 is a new request
    for t: ["start 10", "start 1500", "start 12345678"]
        chal_setup()
        harness.eq(user("start", 0), "challenge", w)
        harness.eq(s_cmd.code, 482193, w)
        harness.eq(user(t, 21 * SEC), "challenge", w + " " + t)
        harness.eq(s_cmd.args, t[6 ..], w)
        harness.eq(s_cmd.code, 482194, w)
    end
    # ... but exactly 6 digits is still an answer
    chal_setup()
    harness.eq(user("start", 0), "challenge", w)
    harness.eq(user("start 123456", 21 * SEC), "bad_code", w)
    harness.eq(user("start 482193", 22 * SEC), "accept", w)
    # 9..12 digits stay the epoch path (stale here), 13+ are args
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("lock 123456789", 21 * SEC), "stale", w)
    # pending is per word: START 10 with a LOCK code pending is a request
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("start 10", 21 * SEC), "challenge", w)
    harness.eq(s_cmd.args, "10", w)
    # an expired code is no code pending
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("lock 10", 121 * SEC), "challenge", w)
    harness.eq(s_cmd.args, "10", w)
end

def test_epoch_path_unchanged()
    var w = "test_epoch_path_unchanged"
    chal_setup()
    harness.eq(user("lock " + str(NOW), 1 * SEC), "accept", w)
    harness.eq(s_cmd.t, NOW, w)
    harness.eq(user("lock " + str(NOW - 1), 2 * SEC), "replay", w)
    harness.eq(user("lock " + str(NOW - 181), 3 * SEC), "stale", w)
    # a 4-digit token beside an epoch is an argument
    harness.eq(user("echo 4821 " + str(NOW + 1), 4 * SEC), "accept", w)
    harness.eq(s_cmd.args, "4821", w)
    harness.eq(user("lock", 5 * SEC), "challenge", w)
end

def test_open_commands_unaffected()
    var w = "test_open_commands_unaffected"
    chal_setup()
    harness.eq(user("status", 1 * SEC), "accept", w)
    harness.eq(user("open 482193", 12 * SEC), "accept", w)
    harness.eq(s_cmd.args, "482193", w)
    harness.eq(s_cmd.t, 0, w)
    harness.eq(user("s door 0042", 23 * SEC), "accept", w)
    harness.eq(s_cmd.args, "door 0042", w)
    # they leave a pending challenge alone, and run while locked out
    harness.eq(user("lock", 24 * SEC), "challenge", w)
    harness.eq(user("ping", 34 * SEC), "accept", w)
    for i: 1 .. 3
        harness.eq(user("lock 100001", (24 + i * 21) * SEC), "bad_code", w)
    end
    harness.eq(user("lock", 90 * SEC), "locked", w)
    harness.eq(user("status", 101 * SEC), "accept", w)
end

def test_unknown_word_never_gets_a_code()
    var w = "test_unknown_word_never_gets_a_code"
    chal_setup()
    harness.eq(user("horn", 1 * SEC), "unknown_cmd", w)
    harness.eq(user("horn 482193", 22 * SEC), "unknown_cmd", w)
end

def test_unproven_senders_get_no_challenge()
    var w = "test_unproven_senders_get_no_challenge"
    chal_setup()
    harness.eq(send_dm(0x11223344, KEY_J, "lock", 1 * SEC), "stranger", w)
    harness.eq(send_dm(USER, nil, "lock", 2 * SEC), "not_pki", w)
    harness.eq(send_dm(USER, KEY_X, "lock", 3 * SEC), "key", w)
    harness.eq(send_dm(HA, nil, "lock", 4 * SEC), "not_pki", w)
    # none of those issued a code, counted a bad answer or took the gap
    for i: 0 .. 4
        harness.eq(send_dm(USER, nil, "lock 100001", 5 * SEC), "not_pki", w)
        harness.eq(send_dm(USER, KEY_X, "lock 100001", 5 * SEC), "key", w)
    end
    harness.eq(user("lock", 6 * SEC), "challenge", w)
    harness.eq(send_dm(USER, nil, "lock 482193", 7 * SEC), "not_pki", w)
    harness.eq(user("lock 482193", 9 * SEC), "accept", w)
end

def test_seen_ring_applies_first()
    var w = "test_seen_ring_applies_first"
    chal_setup()
    harness.eq(user("lock", 1 * SEC), "challenge", w)
    # the same packet again, long after the gap: a replay, no code
    harness.eq(run_pkt(true, 60 * SEC), "replay", w)
    harness.eq(user("lock 482193", 61 * SEC), "accept", w)
    harness.eq(run_pkt(true, 62 * SEC), "replay", w)
end

def test_reply_text_rules()
    var w = "test_reply_text_rules"
    var c = gate.cmd()
    c.cmd = "LOCK"
    for v: ["stale", "replay", "before_boot", "locked"]
        harness.eq(gate.reply_text(v, true, c, 64), nil, w + " " + v)
    end
    harness.eq(gate.reply_text("format", false, c, 64), nil, w)
    harness.eq(gate.reply_text("format", true, c, 64),
               "LOCK refused: could not read the command", w)
    c.cmd = ""
    harness.eq(gate.reply_text("format", true, c, 64),
               "? refused: could not read the command", w)
    # a challenge is answered even with reply_refusals off
    c.code = 42
    c.cmd = "START"
    harness.eq(gate.reply_text("challenge", false, c, 64), "START 000042", w)
end

# ---- test_chal2.c ----

def test_lockout_after_three_bad_answers()
    var w = "test_lockout_after_three_bad_answers"
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    # the replay-guess loop: request, wrong answer, repeated
    harness.eq(user("lock 100001", 21 * SEC), "bad_code", w)
    harness.eq(user("lock", 42 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482193, w)                     # the same code
    harness.eq(user("lock 100002", 63 * SEC), "bad_code", w)
    harness.eq(user("lock 100003", 84 * SEC), "bad_code", w)
    # locked 10 min from the third; its own reply held the gap: silent
    harness.eq(user("lock", 90 * SEC), "locked", w)
    harness.eq(user("lock 482193", 100 * SEC), "locked", w)
    # the one notice, when the gap allows; then silence again
    harness.eq(user("lock 482193", 110 * SEC), "lock_notice", w)
    harness.eq(s_cmd.code, 10, w)                         # 574 s: 10 min
    harness.eq(user("lock", 140 * SEC), "locked", w)
    harness.eq(user("lock 482193", 84 * SEC + 599 * SEC), "locked", w)
    harness.eq(reply("locked", true, 8), nil, w)
    # the other sender is not locked
    harness.eq(send_dm(HA, KEY_X, "lock", 100 * SEC), "challenge", w)
    # then it works again; the old code expired
    harness.eq(user("lock", 84 * SEC + 600 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)
end

def three_bad(t0)
    for i: 1 .. 3
        harness.eq(user("lock 100001", t0 + i * 21 * SEC), "bad_code", "three_bad")
    end
end

def test_lock_notice_text_and_rounding()
    var w = "test_lock_notice_text_and_rounding"
    chal_setup()
    three_bad(0)                                          # locked until 63 + 600 s
    harness.eq(user("lock", 70 * SEC), "locked", w)       # in the gap
    harness.eq(user("lock", 83 * SEC), "lock_notice", w)
    harness.eq(s_cmd.code, 10, w)                         # 580 s -> 10 min
    # the notice is sent even with reply_refusals off
    harness.eq(reply("lock_notice", false, 96),
               "too many wrong codes: codes are locked for 10 "
               "min, wait and then send the command word again", w)
    chal_setup()                                          # 61 s left: 2 min; 60 s: 1 min
    three_bad(0)
    harness.eq(user("lock", 602 * SEC), "lock_notice", w)
    harness.eq(s_cmd.code, 2, w)
    chal_setup()
    three_bad(0)
    harness.eq(user("lock 123456", 603 * SEC), "lock_notice", w)
    harness.eq(s_cmd.code, 1, w)
    # each lockout gets its own notice
    chal_setup()
    three_bad(0)
    harness.eq(user("lock", 100 * SEC), "lock_notice", w)
    harness.eq(user("lock", 700 * SEC), "challenge", w)
    three_bad(700 * SEC)                                  # 20 min from 763 s
    harness.eq(user("lock", 800 * SEC), "lock_notice", w)
    harness.eq(s_cmd.code, 20, w)                         # 1163 s -> 20 min
    harness.eq(user("lock", 900 * SEC), "locked", w)
end

def test_lockout_escalates_and_caps()
    var w = "test_lockout_escalates_and_caps"
    var t = 0
    var want_s = chal.LOCK_S
    chal_setup()
    for level: 0 .. 13                                    # 5 of them at the cap
        t += 21 * SEC
        harness.eq(user("lock 100001", t), "bad_code", w)
        t += 21 * SEC
        harness.eq(user("lock 100002", t), "bad_code", w)
        t += 21 * SEC
        harness.eq(user("lock 100003", t), "bad_code", w)
        var t3 = t
        harness.ok(is_locked(user("lock", t3 + 25 * SEC)), w)         # the notice
        harness.eq(user("lock", t3 + want_s * SEC - 1), "locked", w)
        t = t3 + want_s * SEC
        harness.eq(user("lock", t), "challenge", w)
        want_s *= 2
        if want_s > chal.LOCK_MAX_S want_s = chal.LOCK_MAX_S end
    end
    harness.eq(want_s, 24 * 3600, w)
end

def test_owner_code_survives_a_guess_run_below_the_limit()
    var w = "test_owner_code_survives_a_guess_run_below_the_limit"
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("lock 100001", 21 * SEC), "bad_code", w)
    harness.eq(user("lock 100002", 42 * SEC), "bad_code", w)
    harness.eq(user("lock 482193", 63 * SEC), "accept", w)
    # the success reset the counter: two more bad ones do not lock
    harness.eq(user("lock 100001", 84 * SEC), "bad_code", w)
    harness.eq(user("lock 100002", 105 * SEC), "bad_code", w)
    harness.eq(user("lock", 126 * SEC), "challenge", w)
end

def test_epoch_path_and_lockout()
    var w = "test_epoch_path_and_lockout"
    chal_setup()
    three_bad(0)
    harness.eq(user("lock", 70 * SEC), "locked", w)
    # locked out, the epoch form still works
    harness.eq(user("lock " + str(NOW), 71 * SEC), "accept", w)
    harness.eq(s_cmd.t, NOW, w)
    # and its acceptance ended the lockout (not the escalation level)
    harness.eq(user("lock", 84 * SEC), "challenge", w)
    three_bad(84 * SEC)
    # the escalation level stays: the second lockout is 20 min, not 10
    harness.ok(is_locked(user("lock", (147 + 25) * SEC)), w)
    harness.eq(user("lock", (147 + 1199) * SEC), "locked", w)
    harness.eq(user("lock", (147 + 1200) * SEC), "challenge", w)
    # a refused epoch command (stale) does not reset anything
    chal_setup()
    three_bad(0)
    harness.eq(user("lock " + str(NOW - 181), 70 * SEC), "stale", w)
    harness.eq(user("lock", 71 * SEC), "locked", w)
end

def test_slots_per_word()
    var w = "test_slots_per_word"
    chal_setup()                                          # four words, four live codes
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)
    harness.eq(user("echo", 42 * SEC), "challenge", w)
    harness.eq(user("start", 63 * SEC), "challenge", w)
    # a replayed request for another word re-sends, never replaces
    harness.eq(user("unlock", 84 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482194, w)
    harness.eq(user("lock 482193", 85 * SEC), "accept", w)
    harness.eq(user("echo 482195", 86 * SEC), "accept", w)
    harness.eq(user("start 482196", 87 * SEC), "accept", w)
    harness.eq(user("unlock 482194", 88 * SEC), "accept", w)

    chal_setup()                                          # full: the LRU slot goes
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(user("echo", 42 * SEC), "challenge", w)
    harness.eq(user("start", 63 * SEC), "challenge", w)
    harness.eq(user("lock", 84 * SEC), "challenge", w)     # touches it
    harness.eq(user("stop", 105 * SEC), "challenge", w)
    harness.eq(s_cmd.code, 482197, w)
    harness.eq(user("stop 482197", 106 * SEC), "accept", w)
    harness.eq(user("unlock 482194", 107 * SEC), "bad_code", w)
    harness.eq(user("lock 482193", 108 * SEC), "accept", w)

    chal_setup()                                          # an expired slot goes first
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(user("echo", 42 * SEC), "challenge", w)
    harness.eq(user("start", 63 * SEC), "challenge", w)
    harness.eq(user("lock", 84 * SEC), "challenge", w)     # newest use
    harness.eq(user("stop", 125 * SEC), "challenge", w)    # lock expired
    harness.eq(user("unlock 482194", 130 * SEC), "accept", w)
    harness.eq(user("echo 482195", 131 * SEC), "accept", w)
    harness.eq(user("start 482196", 132 * SEC), "accept", w)

    chal_setup()                                          # the owner's code survives a flood
    harness.eq(user("lock", 0), "challenge", w)
    for i: 1 .. 30
        user(i % 3 == 0 ? "unlock" : i % 3 == 1 ? "echo" : "start", i * 3 * SEC)
    end
    harness.eq(user("lock 482193", 95 * SEC), "accept", w)
end

def test_args_change_and_uncounted_answers()
    var w = "test_args_change_and_uncounted_answers"
    chal_setup()                                          # owner changed their mind
    harness.eq(user("echo hello", 0), "challenge", w)
    harness.eq(user("echo bye 12", 21 * SEC), "challenge", w)
    harness.eq(s_cmd.args, "bye 12", w)
    harness.eq(s_cmd.code, 482194, w)
    harness.eq(user("echo bye 12 482194", 22 * SEC), "accept", w)
    harness.eq(s_cmd.args, "bye 12", w)

    chal_setup()                                          # same args, wrong length: an answer
    harness.eq(user("echo hello", 0), "challenge", w)
    for i: 1 .. 4
        harness.eq(user("echo hello 12", i * 21 * SEC), "bad_code", w)
    end
    harness.eq(user("echo hello 1234567", 105 * SEC), "bad_code", w)
    # never counted: no lockout, the live code still works
    harness.eq(user("echo hello 482193", 106 * SEC), "accept", w)

    chal_setup()                                          # exactly 6 digits counts
    harness.eq(user("echo hello", 0), "challenge", w)
    for i: 1 .. 3
        harness.eq(user("echo hello 123456", i * 21 * SEC), "bad_code", w)
    end
    harness.ok(is_locked(user("echo hello 482193", 70 * SEC)), w)
end

def test_level_kept_across_accepts_and_decays()
    var w = "test_level_kept_across_accepts_and_decays"
    chal_setup()                                          # attacker keeps guessing
    three_bad(0)                                          # level 0: 10 min, until 663 s
    harness.eq(user("lock", 663 * SEC), "challenge", w)
    harness.eq(user("lock 482193", 670 * SEC), "accept", w)
    # the owner's success does not reset the level: next lockout is 20 min
    three_bad(670 * SEC)                                  # locked until 733 + 1200
    harness.ok(is_locked(user("lock", (733 + 25) * SEC)), w)
    harness.eq(user("lock", (733 + 1199) * SEC), "locked", w)
    harness.eq(user("lock", (733 + 1200) * SEC), "challenge", w)
    harness.eq(user("lock 482194", (733 + 1201) * SEC), "accept", w)
    # and a third: 40 min
    three_bad(2000 * SEC)
    harness.ok(is_locked(user("lock", (2063 + 25) * SEC)), w)
    harness.eq(user("lock", (2063 + 2399) * SEC), "locked", w)
    harness.eq(user("lock", (2063 + 2400) * SEC), "challenge", w)

    # one level per 24 h without a bad answer
    chal_setup()
    for round: 0 .. 1                                     # two lockouts: level 2
        three_bad(round * 2000 * SEC)
    end
    var day = 100000 * SEC                                # 27.7 h after the last bad one
    harness.eq(user("lock 100001", day), "bad_code", w)   # level 1
    harness.eq(user("lock 100002", day + 21 * SEC), "bad_code", w)
    harness.eq(user("lock 100003", day + 42 * SEC), "bad_code", w)
    # locked 10 min << 1 = 20 min
    harness.ok(is_locked(user("lock", day + 67 * SEC)), w)
    harness.eq(user("lock", day + 42 * SEC + 1199 * SEC), "locked", w)
    harness.eq(user("lock", day + 42 * SEC + 1200 * SEC), "challenge", w)
    # no bad answer for 3 days: level back to 0 (10 min)
    day += 3 * 86400 * SEC
    harness.eq(user("lock 100001", day), "bad_code", w)
    harness.eq(user("lock 100002", day + 21 * SEC), "bad_code", w)
    harness.eq(user("lock 100003", day + 42 * SEC), "bad_code", w)
    harness.ok(is_locked(user("lock", day + 67 * SEC)), w)
    harness.eq(user("lock", day + 42 * SEC + 599 * SEC), "locked", w)
    harness.eq(user("lock", day + 42 * SEC + 600 * SEC), "challenge", w)
end

def test_refusal_replies_share_the_gap()
    var w = "test_refusal_replies_share_the_gap"
    chal_setup()                                          # a flood of malformed packets
    var replies = 0
    for i: 0 .. 49
        var v = user("lo-ck 1", i * SEC / 3)
        if v == "format"
            replies += 1
        else
            harness.eq(v, "chal_limit", w)
        end
    end
    harness.eq(replies, 1, w)
    harness.eq(user("lo-ck 1", 40 * SEC), "format", w)

    chal_setup()                                          # the gap is shared by all replies
    harness.eq(user("horn", 0), "unknown_cmd", w)
    harness.eq(user("lock", 5 * SEC), "chal_limit", w)
    harness.eq(user("horn", 10 * SEC), "chal_limit", w)
    harness.eq(user("lock", 20 * SEC), "challenge", w)
    harness.eq(user("lock 111111", 30 * SEC), "chal_limit", w)
    harness.eq(user("horn", 39 * SEC), "chal_limit", w)
    harness.eq(user("lock 111111", 40 * SEC), "bad_code", w)
    # the other sender has a gap of its own
    harness.eq(send_dm(HA, KEY_X, "horn", 41 * SEC), "unknown_cmd", w)

    # no clock and a time too far ahead are refusals under the gap too
    chal_setup()
    make_dm(USER, KEY_J, "lock " + str(NOW))
    harness.eq(run_pkt(false, 0), "no_clock", w)
    harness.eq(run_pkt(false, 30 * SEC), "replay", w)     # same packet
    make_dm(USER, KEY_J, "lock " + str(NOW + 1))
    harness.eq(run_pkt(false, 10 * SEC), "chal_limit", w)
    harness.eq(send_dm(USER, KEY_J, "lock " + str(NOW + 181), 40 * SEC), "future", w)
    harness.eq(send_dm(USER, KEY_J, "lock " + str(NOW + 182), 41 * SEC), "chal_limit", w)

    # a replied refusal is remembered: its immediate repeat is a replay
    chal_setup()
    make_dm(USER, KEY_J, "horn")
    harness.eq(run_pkt(true, 0), "unknown_cmd", w)
    harness.eq(run_pkt(true, 1 * SEC), "replay", w)
    harness.eq(run_pkt(true, 60 * SEC), "replay", w)
    make_dm(USER, KEY_J, "lo-ck 1")
    harness.eq(run_pkt(true, 80 * SEC), "format", w)
    harness.eq(run_pkt(true, 81 * SEC), "replay", w)
end

def test_one_open_command_per_ten_seconds()
    var w = "test_one_open_command_per_ten_seconds"
    chal_setup()
    harness.eq(user("status", 0), "accept", w)
    harness.eq(user("status", 5 * SEC), "chal_limit", w)
    harness.eq(user("STATUS", 9 * SEC), "chal_limit", w)
    harness.eq(gate.verdict_word("chal_limit"), "rate_limited", w)
    # whatever the word: one per sender
    harness.eq(user("ping", 5 * SEC), "chal_limit", w)
    harness.eq(user("open", 9 * SEC), "chal_limit", w)
    harness.eq(user("s", 9 * SEC), "chal_limit", w)
    # the limited repeats did not move the window
    harness.eq(user("ping", 10 * SEC), "accept", w)
    harness.eq(user("status", 19 * SEC), "chal_limit", w)
    harness.eq(user("status", 20 * SEC), "accept", w)
    # another sender is independent
    harness.eq(send_dm(HA, KEY_X, "status", 20 * SEC), "accept", w)

    chal_setup()                                          # a replayed capture, 100 times
    var runs = 0
    for i: 0 .. 99
        if user("status", i * SEC / 10) == "accept" runs += 1 end
    end
    harness.eq(runs, 1, w)

    # the limited packet is remembered too
    chal_setup()
    harness.eq(user("status", 0), "accept", w)
    harness.eq(user("status", 1 * SEC), "chal_limit", w)
    harness.eq(run_pkt(true, 60 * SEC), "replay", w)

    # trailing digits stay args
    chal_setup()
    harness.eq(user("open 482193", 0), "accept", w)
    harness.eq(s_cmd.args, "482193", w)
    harness.eq(user("open 7", 3 * SEC), "chal_limit", w)

    # independent of the 20 s reply gap, both ways
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("status", 1 * SEC), "accept", w)
    harness.eq(user("lock", 2 * SEC), "chal_limit", w)
    harness.eq(user("status", 11 * SEC), "accept", w)
    harness.eq(user("lock", 20 * SEC), "challenge", w)
    harness.eq(user("status", 21 * SEC), "accept", w)
end

def test_reply_is_the_answer_to_send_back()
    var w = "test_reply_is_the_answer_to_send_back"
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    var buf = reply("challenge", true, 96)
    harness.eq(buf, "LOCK 482193", w)
    # pasting the exact reply back runs it
    harness.eq(user(buf, 5 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "LOCK", w)
    harness.eq(s_cmd.args, "", w)

    chal_setup()                                          # with args, and a re-sent code
    harness.eq(user("echo hello  there", 0), "challenge", w)
    harness.eq(reply("challenge", true, 96), "ECHO hello there 482193", w)
    harness.eq(user("echo hello there", 25 * SEC), "challenge", w)
    buf = reply("challenge", true, 96)
    harness.eq(buf, "ECHO hello there 482193", w)
    harness.eq(user(buf, 26 * SEC), "accept", w)
    harness.eq(s_cmd.args, "hello there", w)

    chal_setup()                                          # leading zeros, lower case paste
    s_next_rand = 7
    harness.eq(user("unlock", 0), "challenge", w)
    harness.eq(reply("challenge", true, 96), "UNLOCK 000007", w)
    harness.eq(user("unlock 000007", 1 * SEC), "accept", w)
end

def test_bare_code_matches_the_newest_slot_only()
    var w = "test_bare_code_matches_the_newest_slot_only"
    chal_setup()                                          # four live slots, four words
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(user("echo hello", 42 * SEC), "challenge", w)
    harness.eq(user("start", 63 * SEC), "challenge", w)
    # an OLDER slot's code is a miss: bad_code, counted, CODE
    harness.eq(user("482195", 84 * SEC), "bad_code", w)
    harness.eq(s_cmd.cmd, "CODE", w)
    harness.eq(s_st.chal[0].bad, 1, w)
    # the newest (START) is accepted
    harness.eq(user("482196", 85 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "START", w)
    harness.eq(s_cmd.t, 0, w)
    harness.eq(s_cmd.sender, 0, w)
    # then the next newest is ECHO (spaces trimmed)
    harness.eq(user("  482195  ", 86 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "ECHO", w)
    harness.eq(s_cmd.args, "hello", w)
    # LOCK is the oldest: a bare code misses, the full answer still works
    harness.eq(user("482193", 87 * SEC), "bad_code", w)
    harness.eq(user("lock 482193", 108 * SEC), "accept", w)
    # the re-sent code of a word is not newer than a later one
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("unlock", 21 * SEC), "challenge", w)
    harness.eq(user("lock", 42 * SEC), "challenge", w)    # re-sent
    harness.eq(user("482194", 43 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "UNLOCK", w)
    # an accepted bare code clears the reply gap, like a full answer
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("482193", 3 * SEC), "accept", w)
    harness.eq(user("unlock", 5 * SEC), "challenge", w)
    # the seen ring applies first
    harness.eq(run_pkt(true, 60 * SEC), "replay", w)
end

def test_bare_wrong_code_is_counted_and_replied_once()
    var w = "test_bare_wrong_code_is_counted_and_replied_once"
    chal_setup()
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("111111", 21 * SEC), "bad_code", w)
    harness.eq(s_cmd.cmd, "CODE", w)
    harness.eq(reply("bad_code", true, 64),
               "CODE refused: wrong or old code, send the word for a new code", w)
    harness.eq(user("222222", 30 * SEC), "chal_limit", w)  # counted
    harness.eq(user("333333", 41 * SEC), "bad_code", w)    # third
    # the live code was not spent, but the path is locked now
    harness.ok(user("482193", 70 * SEC) != "accept", w)
    harness.ok(is_locked(user("lock 482193", 90 * SEC)), w)

    chal_setup()                                          # nothing pending at all
    harness.eq(user("482193", 1 * SEC), "bad_code", w)
    harness.eq(s_cmd.cmd, "CODE", w)
end

def test_bare_code_expired_locked_and_other_senders()
    var w = "test_bare_code_expired_locked_and_other_senders"
    chal_setup()                                          # expiry
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(user("482193", 121 * SEC), "bad_code", w)

    chal_setup()                                          # locked: silent, nothing runs
    harness.eq(user("lock", 0), "challenge", w)
    three_bad(0)
    harness.eq(user("482193", 70 * SEC), "locked", w)     # in the gap
    harness.eq(user("482193", 83 * SEC), "lock_notice", w)   # once
    harness.eq(user("482193", 120 * SEC), "locked", w)

    chal_setup()                                          # codes are per sender
    harness.eq(user("lock", 0), "challenge", w)
    harness.eq(send_dm(HA, KEY_X, "482193", 1 * SEC), "bad_code", w)
    harness.eq(s_cmd.cmd, "CODE", w)
    s_next_rand = 999999
    harness.eq(send_dm(HA, KEY_X, "stop", 30 * SEC), "challenge", w)
    harness.eq(user("999999", 31 * SEC), "bad_code", w)   # not HA's
    harness.eq(send_dm(HA, KEY_X, "999999", 32 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "STOP", w)
    harness.eq(s_cmd.sender, 1, w)

    # strangers and unproven senders never reach it
    chal_setup()
    harness.eq(send_dm(0x11223344, KEY_J, "482193", 1 * SEC), "stranger", w)
    harness.eq(send_dm(USER, nil, "482193", 2 * SEC), "not_pki", w)
    harness.eq(send_dm(USER, KEY_X, "482193", 3 * SEC), "key", w)
end

def test_bare_number_other_lengths()
    var w = "test_bare_number_other_lengths"
    chal_setup()                                          # 5 and 7 digits: not an answer
    harness.eq(user("48219", 0), "unknown_cmd", w)
    harness.eq(user("4821930", 21 * SEC), "unknown_cmd", w)
    harness.eq(user("12345678", 42 * SEC), "unknown_cmd", w)
    for i: 0 .. 4                                         # and never counted
        harness.eq(user("48219", (63 + i * 21) * SEC), "unknown_cmd", w)
    end
    harness.eq(user("lock", 200 * SEC), "challenge", w)

    chal_setup()                                          # with any word allowed: a word
    s_cfg.commands = ""
    harness.eq(user("48219", 0), "challenge", w)
    harness.eq(s_cmd.cmd, "48219", w)
    # 6 digits plus args is a word with args, not a bare code
    chal_setup()
    harness.eq(user("482193 lock", 0), "unknown_cmd", w)
end

def test_trailing_punctuation_is_stripped()
    var w = "test_trailing_punctuation_is_stripped"
    chal_setup()
    harness.eq(user("lock.", 0), "challenge", w)
    harness.eq(s_cmd.cmd, "LOCK", w)
    harness.eq(s_cmd.args, "", w)
    harness.eq(user("LOCK 482193.", 1 * SEC), "accept", w)
    harness.eq(user("unlock!", 2 * SEC), "challenge", w)
    harness.eq(user("482194.", 3 * SEC), "accept", w)     # bare
    harness.eq(s_cmd.cmd, "UNLOCK", w)
    harness.eq(user("start", 4 * SEC), "challenge", w)
    harness.eq(user("  482195 ?!., ", 5 * SEC), "accept", w)
    harness.eq(s_cmd.cmd, "START", w)
    # the epoch form too
    harness.eq(user("lock " + str(NOW) + ".", 6 * SEC), "accept", w)
    harness.eq(s_cmd.t, NOW, w)

    # only at the end: punctuation inside stays
    chal_setup()
    harness.eq(user("echo hi. there", 0), "challenge", w)
    harness.eq(s_cmd.args, "hi. there", w)
    chal_setup()
    harness.eq(user("echo a.b, c", 0), "challenge", w)
    harness.eq(s_cmd.args, "a.b, c", w)
    chal_setup()
    harness.eq(user("echo hello!", 0), "challenge", w)
    harness.eq(s_cmd.args, "hello", w)
    # a mid-text mark does not make a bare code: 482.193 is a word
    chal_setup()
    harness.eq(user("482.193", 0), "format", w)
    # nothing but punctuation is empty
    chal_setup()
    harness.eq(user("...", 0), "format", w)
    harness.eq(user(" ?! ", 5 * SEC), "chal_limit", w)
end

test_challenge_issued_and_reply_text()
test_challenge_needs_no_wall_clock()
test_correct_code_accepted_once()
test_bad_answer_keeps_the_pending_code()
test_expiry()
test_code_bound_to_word_and_args()
test_reply_gap_and_resend()
test_other_args_replace_only_after_the_gap()
test_accepted_answer_clears_the_gap()
test_senders_are_independent()
test_flood_gets_one_reply_per_gap()
test_codes_are_six_digits_and_never_repeat()
test_token_table()
test_epoch_path_unchanged()
test_open_commands_unaffected()
test_unknown_word_never_gets_a_code()
test_unproven_senders_get_no_challenge()
test_seen_ring_applies_first()
test_reply_text_rules()

test_lockout_after_three_bad_answers()
test_lock_notice_text_and_rounding()
test_lockout_escalates_and_caps()
test_owner_code_survives_a_guess_run_below_the_limit()
test_epoch_path_and_lockout()
test_slots_per_word()
test_args_change_and_uncounted_answers()
test_level_kept_across_accepts_and_decays()
test_refusal_replies_share_the_gap()
test_one_open_command_per_ten_seconds()
test_reply_is_the_answer_to_send_back()
test_bare_code_matches_the_newest_slot_only()
test_bare_wrong_code_is_counted_and_replied_once()
test_bare_code_expired_locked_and_other_senders()
test_bare_number_other_lengths()
test_trailing_punctuation_is_stripped()
