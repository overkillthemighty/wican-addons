# cfg.be: allow1..allow4, the other settings, and failing closed.
harness.source("chal.be")
var G = harness.source("gate.be")
var P = harness.source("pki.be")
harness.source("report.be")
var C = harness.source("cfg.be")

# 64 hex digits of a test key (not a real radio's)
var HEX = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
var KEY = bytes(HEX)

def base(over)
    var s = {"enabled": true, "require_pki": true, "window_s": 180,
             "open_cmds": "S,STATUS,PING", "commands": "", "reply_refusals": true,
             "heartbeat_s": 300, "report": "", "report_to": "", "hop_limit": 0,
             "report_retries": 3, "report_ack_s": 60, "report_idle_s": 0,
             "report_active": "", "report_port": 256,
             "allow1": "", "allow2": "", "allow3": "", "allow4": ""}
    for k: over.keys() s[k] = over[k] end
    return s
end

# --- a good configuration
var c = C.parse(base({"allow1": "alice !1a2b3c9c " + HEX,
                      "allow3": "  bob\t439041181   " + HEX + "  "}))
harness.eq(c["state"], "ok", "good: state")
harness.eq(c["errors"], [], "good: no errors")
harness.eq(size(c["auth"]["allow"]), 2, "good: two senders, allow2 and allow4 unused")
harness.eq(c["auth"]["allow"][0]["name"], "alice")
harness.eq(c["auth"]["allow"][0]["node"], 0x1a2b3c9c)
harness.eq(c["auth"]["allow"][0]["key"], KEY)
harness.eq(c["auth"]["allow"][0]["key_set"], true)
harness.eq(c["auth"]["allow"][1]["name"], "bob", "tabs and extra spaces split words")
harness.eq(c["auth"]["allow"][1]["node"], 439041181)
harness.eq(c["enabled"], true)
harness.eq(c["auth"]["open_cmds"], "S,STATUS,PING")
harness.eq(c["rep"]["n"], 0, "an empty report list is valid")

# --- no key: refused while require_pki is on, allowed when off
c = C.parse(base({"allow1": "alice !1a2b3c9c"}))
harness.eq(c["state"], "config_error", "no key with require_pki: config_error")
harness.eq(size(c["auth"]["allow"]), 0, "no key with require_pki: sender left out")
harness.ok(string.find(c["errors"][0], "allow1: ") == 0, "the sentence names allow1")
c = C.parse(base({"allow1": "alice !1a2b3c9c", "require_pki": false}))
harness.eq(c["state"], "ok", "no key, require_pki off")
harness.eq(c["auth"]["allow"][0]["key_set"], false)
harness.eq(c["auth"]["allow"][0]["key"], nil)

# --- each bad sender is left out, the others stay (fail closed per item)
c = C.parse(base({"allow1": "alice !1a2b3c9c " + HEX,
                  "allow2": "last !11 " + HEX,
                  "allow3": "!22 !33 " + HEX,
                  "allow4": "carol !zz " + HEX}))
harness.eq(c["state"], "config_error")
harness.eq(size(c["auth"]["allow"]), 1, "three bad senders left out")
harness.eq(size(c["errors"]), 3)
harness.ok(string.find(c["errors"][0], "allow2: the name \"last\" is reserved") == 0,
           c["errors"][0])
harness.ok(string.find(c["errors"][1], "allow3: the name \"!22\" is reserved") == 0,
           c["errors"][1])
harness.ok(string.find(c["errors"][2], "allow4: node \"!zz\" is not a node id") == 0,
           c["errors"][2])

c = C.parse(base({"allow1": "alice", "allow2": "a b c d"}))
harness.eq(size(c["errors"]), 2, "one word, four words: both refused")
harness.ok(string.find(c["errors"][0], "allow1: write it as name, node id and key") == 0)

c = C.parse(base({"allow1": "abcdefghijklmnop !11 " + HEX}))
harness.ok(string.find(c["errors"][0], "longer than 15 characters") >= 0, "a 16-byte name")

c = C.parse(base({"allow1": "alice !11 notakey"}))
harness.ok(string.find(c["errors"][0], "allow1: key not recognised") == 0, c["errors"][0])

c = C.parse(base({"allow1": "alice !11 " + HEX, "allow2": "bob 17 " + HEX}))
harness.eq(size(c["auth"]["allow"]), 1, "the same node twice: the second left out")
harness.eq(c["errors"], ["allow2: node 17 is listed twice"])

# --- report list and port: a bad one means no reports, the senders stay
c = C.parse(base({"allow1": "alice !11 " + HEX, "report": "SOC/0.5,KM/1/4"}))
harness.eq(c["state"], "ok")
harness.eq(c["rep"]["n"], 2)
c = C.parse(base({"allow1": "alice !11 " + HEX, "report": "SOC/0"}))
harness.eq(c["state"], "config_error", "a bad report list")
harness.eq(c["rep"], nil, "no reports")
harness.eq(size(c["auth"]["allow"]), 1, "the senders stay")
c = C.parse(base({"report_port": 257, "report": "SOC/0.5"}))
harness.eq(c["rep"], nil, "port 257 refused: no reports")
harness.eq(c["errors"][0], harness.has_oracle() ? harness.ml_report_port_refused(257)
                                                 : c["errors"][0], "the C's sentence")

# --- defaults when a key is missing or of another type
c = C.parse({})
harness.eq(c["enabled"], false)
harness.eq(c["auth"]["require_pki"], true)
harness.eq(c["auth"]["window_s"], 180)
harness.eq(c["heartbeat_s"], 300)
harness.eq(c["report_retries"], 3)
harness.eq(c["state"], "ok", "nothing set: no senders, no error")
harness.eq(c["report_on_test"], "above", "no test set: above (older configurations)")
harness.eq(c["report_on_value"], 0.0, "no number set: 0")

# --- the car-on test (0.1.4)
c = C.parse(base({"report_active": "PWR", "report_on_test": "equals",
                  "report_on_value": "2.5"}))
harness.eq(c["errors"], [], "equals 2.5: no error")
harness.eq(c["report_on_test"], "equals")
harness.eq(c["report_on_value"], 2.5)
c = C.parse(base({"report_on_test": "not_equals", "report_on_value": "-3"}))
harness.eq(c["report_on_value"], -3.0, "a negative number")
c = C.parse(base({"report_on_test": "sometimes"}))
harness.eq(c["errors"], ["report_on_test: sometimes is not one of " +
                         "above, at_most, equals, not_equals"], "a bad test")
harness.eq(c["report_on_test"], "off", "a bad test: the car counts as off")
c = C.parse(base({"report_on_value": "2x"}))
harness.eq(c["errors"], ["report_on_value: 2x is not a number"], "a bad number")
harness.eq(c["report_on_test"], "off", "a bad number: the car counts as off")

# --- the parsers agree with the C (differential, when the oracle is built)
if harness.has_oracle()
    var nodes = ["!1a2b3c9c", "439041180", "!", "!0", "0", "!ffffffff", "4294967295",
                 "4294967296", "!100000000", "!1A2B3C9C", "-1", "+5", " 5", "5 ", "!g",
                 "0x1a", "!00000001", "00000001", "", "last", "!12345678x"]
    for n: nodes
        harness.eq(G.parse_node(n), harness.ml_parse_node(n), "parse_node " + n)
    end
    var keys = [HEX, "q5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5E=",
                "q5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5E", HEX + "0", "", "zz",
                "q5Fz-5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5Fzq5E=", string.toupper(HEX)]
    for k: keys
        harness.eq(G.parse_key(k), harness.ml_parse_key(k), "parse_key " + k)
    end
    for rp: [true, false]
        for k: ["", HEX]
            harness.eq(P.key_refused(rp, "alice", k),
                       harness.ml_pki_key_refused(rp, "alice", k),
                       "key_refused " + str(rp) + " " + k)
        end
    end
end

# --- 0.1.5: a command in both lists asks for a code, and is an error
do
    var c = C.parse(base({"allow1": "alice !1a2b3c9c " + HEX,
                          "open_cmds": "status, lock ,PING", "commands": "LOCK,START"}))
    harness.eq(c["state"], "config_error", "overlap: config_error")
    harness.eq(size(c["errors"]), 1, "overlap: one error")
    harness.eq(c["errors"][0], "open_cmds: LOCK is also under 'Ask for a code first', " +
               "so it asks for a code. Keep it in one list only.", "overlap: the sentence")
    harness.eq(c["auth"]["open_cmds"], "STATUS,PING", "overlap: LOCK left out of open_cmds")
    harness.eq(c["auth"]["commands"], "LOCK,START", "overlap: commands unchanged")
    var g = C.parse(base({"allow1": "alice !1a2b3c9c " + HEX,
                          "open_cmds": "STATUS", "commands": "LOCK"}))
    harness.eq(g["state"], "ok", "no overlap: ok")
    harness.eq(g["auth"]["open_cmds"], "STATUS", "no overlap: kept")
end
