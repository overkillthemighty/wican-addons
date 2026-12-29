# meshtastic: tests of pki.be, ported case by case from mesh_link/host_test/main/test_pki.c
# (volt-build meatpi-components 948d020), 2026-12-27. test_report_port_257_is_refused
# belongs to report.be and is not here.

harness.source("chal.be")
var gate = harness.source("gate.be")
var pki = harness.source("pki.be")

var USER = 0x1a2b3c9c
var HA = 0x3e4f5038
var ME = 0x2c3d4e5f
var T0 = 10 * 1000 * 1000
var KEY_U = bytes("5e1f2a7c01020304000000000000000000000000000000000000000000000000")

def setup(require)
    var cfg = gate.cfg()
    cfg.allow.push(gate.sender("user", USER, KEY_U))
    cfg.allow.push(gate.sender("ha", HA, nil))           # no pinned key
    cfg.n_allow = 2
    cfg.require_pki = require
    return cfg
end

def test_refusal_accept_needs_every_condition()
    var w = "test_refusal_accept_needs_every_condition"
    var s = pki.sent()
    pki.sent_note(s, 77, USER, T0)
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 34, 0, T0 + 1000), USER, w)
    harness.ok(pki.refusal_accept(s, ME, ME, 77, 35, 0, T0) != nil, w)
    harness.ok(pki.refusal_accept(s, ME, ME, 77, 39, 0, T0 + pki.REFUSAL_WINDOW_US) != nil, w)
    # not a refusal error
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 0, 0, T0), nil, w)
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 6, 0, T0), nil, w)
    # not from our own node (or no node number yet)
    harness.eq(pki.refusal_accept(s, ME, HA, 77, 34, 0, T0), nil, w)
    harness.eq(pki.refusal_accept(s, 0, 0, 77, 34, 0, T0), nil, w)
    # an id we did not send PKI-only, or none
    harness.eq(pki.refusal_accept(s, ME, ME, 78, 34, 0, T0), nil, w)
    harness.eq(pki.refusal_accept(s, ME, ME, 0, 34, 0, T0), nil, w)
    # too late, or a clock that went backwards
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 34, 0, T0 + pki.REFUSAL_WINDOW_US + 1), nil,
               w)
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 34, 0, T0 - 1), nil, w)
    # the node marks anything it received: LORA, MQTT, API...
    for t: 1 .. 7
        harness.eq(pki.refusal_accept(s, ME, ME, 77, 34, t, T0), nil, w)
    end
    # a send whose write failed was dropped from the ring
    pki.sent_drop(s, 77)
    harness.eq(pki.refusal_accept(s, ME, ME, 77, 34, 0, T0), nil, w)
end

def test_pki_for_unicast_pins_the_allowed_key()
    var w = "test_pki_for_unicast_pins_the_allowed_key"
    var cfg = setup(true)
    var r = pki.pki_for(cfg, USER)
    harness.eq(r[0], true, w)
    harness.ok(r[1] == cfg.allow[0].key, w)
    r = pki.pki_for(cfg, HA)                              # allowed, no key
    harness.eq(r, [true, nil], w)
    r = pki.pki_for(cfg, 0x2c3d4e5f)                      # not listed
    harness.eq(r, [true, nil], w)
end

def test_pki_for_never_a_broadcast_or_when_off()
    var w = "test_pki_for_never_a_broadcast_or_when_off"
    var cfg = setup(true)
    harness.eq(pki.pki_for(cfg, pki.NODE_BCAST), [false, nil], w)
    cfg = setup(false)
    harness.eq(pki.pki_for(cfg, USER), [false, nil], w)
end

def test_key_rule_sentence_is_exact()
    var w = "test_key_rule_sentence_is_exact"
    harness.eq(pki.key_refused(true, "ha", "", 160),
               "allow \"ha\": key required while require_pki is on "
               "(Meshtastic: Security > Public Key)", w)
    harness.ok(pki.key_refused(true, "ha", nil, 160) != nil, w)
    # a key present is not this rule's business, and require_pki off keeps
    # "empty = any key"
    harness.eq(pki.key_refused(true, "ha", "00", 160), nil, w)
    harness.eq(pki.key_refused(false, "ha", "", 160), nil, w)
    harness.eq(pki.key_refused(false, "ha", nil, 160), nil, w)
    # the worst case, a 15-character name, fits SM_ERR_LEN (128) whole
    var e = pki.key_refused(true, "abcdefghijklmno", "", 128)
    harness.eq(e, "allow \"abcdefghijklmno\": key required while "
                  "require_pki is on (Meshtastic: Security > Public Key)", w)
    harness.ok(size(e) < 110, w)
    # a short buffer truncates, never overruns
    harness.eq(size(pki.key_refused(true, "ha", "", 16)), 15, w)
end

def test_refusal_numbers()
    var w = "test_refusal_numbers"
    harness.ok(pki.is_refusal(34), w)
    harness.ok(pki.is_refusal(35), w)
    harness.ok(pki.is_refusal(39), w)
    for e: [0, 5, 6, 36, 38]
        harness.ok(!pki.is_refusal(e), w)
    end
end

def test_sent_ring_finds_and_wraps()
    var w = "test_sent_ring_finds_and_wraps"
    var s = pki.sent()
    harness.eq(pki.sent_find(s, 0), nil, w)               # 0 never matches
    harness.eq(pki.sent_find(s, 7), nil, w)
    pki.sent_note(s, 7, USER, 1234)
    harness.eq(pki.sent_find(s, 7), [USER, 1234], w)
    pki.sent_drop(s, 7)                                   # the write failed
    harness.eq(pki.sent_find(s, 7), nil, w)
    pki.sent_drop(s, 0)                                   # 0 is never an entry
    pki.sent_note(s, 7, USER, 1234)
    for i: 0 .. pki.SENT_MAX - 1                          # push 7 out
        pki.sent_note(s, 100 + i, HA, 5)
    end
    harness.eq(pki.sent_find(s, 7), nil, w)
    harness.eq(pki.sent_find(s, 100)[0], HA, w)
    harness.ok(pki.sent_find(s, 100 + pki.SENT_MAX - 1) != nil, w)
end

def test_warn_limiter()
    var w = "test_warn_limiter"
    var lim = pki.warn()
    var t0 = 5 * 1000 * 1000
    harness.eq(pki.warn_due(lim, t0), [true, 0], w)       # the first
    harness.eq(pki.warn_due(lim, t0 + 1000)[0], false, w)
    harness.eq(pki.warn_due(lim, t0 + pki.WARN_US - 1)[0], false, w)
    harness.eq(pki.warn_due(lim, t0 + pki.WARN_US), [true, 2], w)   # the two held back
    harness.eq(pki.warn_due(lim, t0 + pki.WARN_US + 1)[0], false, w)
    var z = pki.warn()                                    # a clock at 0
    harness.eq(pki.warn_due(z, 0)[0], true, w)
    harness.eq(pki.warn_due(z, 10)[0], false, w)
end

test_refusal_accept_needs_every_condition()
test_pki_for_unicast_pins_the_allowed_key()
test_pki_for_never_a_broadcast_or_when_off()
test_key_rule_sentence_is_exact()
test_refusal_numbers()
test_sent_ring_finds_and_wraps()
test_warn_limiter()
