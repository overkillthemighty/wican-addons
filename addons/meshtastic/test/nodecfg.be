# Tests of nodecfg.be: the node's configuration out of real handshake frames (official protobuf
# serializer), and the warning words.
# Ported from host_test/main/test_nodecfg.c and test_nodecfg_vectors.h (volt-build
# meatpi-components 948d020), 2026-12-27. Two lines of the C test do not port: feeding a NULL
# pointer with a length of 4 (Berry has no such value; nil is an empty frame), and
# memcmp() of the whole struct (to_map() is compared instead).
var m = harness.source("nodecfg.be")

# Generated 2026-12-10 with the official meshtastic 2.7.9 python protobufs:
# FromRadio{config|moduleConfig|metadata}, one variant per frame as the node sends them during
# want_config. Fake values only.
var FR_CFG_ROUTER = bytes("2a040a020802")
var FR_CFG_MUTE = bytes("2a040a020801")
var FR_CFG_REBC_NONE = bytes("2a060a0410013004")
var FR_CFG_REBC_CORE = bytes("2a040a023005")
var FR_CFG_POWER = bytes("2a071a05080138ac02")
var FR_CFG_WIFI = bytes("2a07220508011a0178")
var FR_CFG_BT_NOPIN = bytes("2a0a3a080801100218c0c407")
var FR_CFG_BT_PIN = bytes("2a0a3a080801100118c0c407")
var FR_CFG_BT_OFF = bytes("2a023a00")
var FR_CFG_SEC = bytes(
    "2a4a42481a20000102030405060708090a0b0c0d0e0f10111213141516171819"
    "1a1b1c1d1e1f1a20202122232425262728292a2b2c2d2e2f3031323334353637"
    "38393a3b3c3d3e3f20014001")
var FR_CFG_SEC_OFF = bytes("2a024200")
var FR_MOD_MQTT = bytes("4a160a14080112106d7174742e6578616d706c652e6f7267")
var FR_MOD_SF_SERVER = bytes("4a082206080118053001")
var FR_MOD_SF_CLIENT = bytes("4a0422020801")
var FR_META = bytes("6a130a0d322e382e312e616263313233342801482b")
var FR_META_LONG = bytes(
    "6a280a26322e382e312e30313233343536373839616263646566303132333435"
    "36373839616263646566")

def feed(c, v)
    return m.ml_nodecfg_feed(c, v)
end

def new()
    var c = m.state()
    m.ml_nodecfg_init(c)
    return c
end

# test_quiet_node_has_no_warnings
def test_quiet_node_has_no_warnings()
    var n = "test_quiet_node_has_no_warnings: "
    var c = new()
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "nothing seen")

    harness.ok(feed(c, FR_CFG_ROUTER), n + "router")
    harness.ok(feed(c, FR_CFG_BT_OFF), n + "bt off")
    harness.ok(feed(c, FR_CFG_SEC_OFF), n + "sec off")
    harness.ok(feed(c, FR_MOD_SF_CLIENT), n + "sf client")
    harness.ok(feed(c, FR_CFG_REBC_CORE), n + "rebroadcast core")
    harness.eq(c.seen, m.ML_NC_DEVICE | m.ML_NC_BLUETOOTH | m.ML_NC_SECURITY | m.ML_NC_SF,
               n + "seen")
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "no warnings")
    harness.ok(!c.bt_enabled, n + "an empty section = false")
    harness.eq(c.n_admin_keys, 0, n + "no admin keys")
    harness.eq(c.rebroadcast_mode, 5, n + "CORE_PORTNUMS_ONLY")
end

# test_each_section_decodes
def test_each_section_decodes()
    var n = "test_each_section_decodes: "
    var c = new()
    harness.ok(feed(c, FR_CFG_ROUTER), n + "router")
    harness.eq(c.role, 2, n + "role 2")

    harness.ok(feed(c, FR_CFG_POWER), n + "power")
    harness.ok(c.is_power_saving, n + "power saving")

    harness.ok(feed(c, FR_CFG_WIFI), n + "wifi")             # + an unknown string field
    harness.ok(c.wifi_enabled, n + "wifi enabled")

    harness.ok(feed(c, FR_CFG_BT_NOPIN), n + "bt no pin")
    harness.ok(c.bt_enabled, n + "bt enabled")
    harness.eq(c.bt_mode, m.ML_BT_NO_PIN, n + "bt mode")

    harness.ok(feed(c, FR_CFG_SEC), n + "security")
    harness.eq(c.n_admin_keys, 2, n + "2 admin keys")
    harness.ok(c.admin_channel_enabled, n + "admin channel")

    harness.ok(feed(c, FR_MOD_MQTT), n + "mqtt")
    harness.ok(c.mqtt_enabled, n + "mqtt enabled")

    harness.ok(feed(c, FR_MOD_SF_SERVER), n + "sf server")
    harness.ok(c.sf_enabled, n + "sf enabled")
    harness.ok(c.sf_server, n + "sf server flag")

    harness.ok(feed(c, FR_META), n + "metadata")
    harness.eq(c.fw, "2.8.1.abc1234", n + "firmware")
    harness.eq(c.seen, 0xFF, n + "all sections seen")
end

# test_all_warnings_and_their_words
def test_all_warnings_and_their_words()
    var n = "test_all_warnings_and_their_words: "
    var c = new()
    feed(c, FR_CFG_MUTE)
    feed(c, FR_CFG_POWER)
    feed(c, FR_CFG_WIFI)
    feed(c, FR_CFG_BT_NOPIN)
    feed(c, FR_CFG_SEC)
    feed(c, FR_MOD_MQTT)
    feed(c, FR_MOD_SF_SERVER)

    var w = m.ml_nodecfg_warnings(c)
    harness.eq(w, 0xFF, n + "mask")
    var l = m.ml_nodecfg_list(w, 160)
    harness.eq(l["count"], 8, n + "8 words")
    harness.eq(l["text"], "bluetooth_on,bluetooth_no_pin,store_forward_server," +
               "admin_channel,mqtt_on,wifi_on,power_saving,no_rebroadcast", n + "list")
    harness.eq(m.ml_nodecfg_word(0), "bluetooth_on", n + "word 0")
    harness.eq(m.ml_nodecfg_word(7), "no_rebroadcast", n + "word 7")
    harness.eq(m.ml_nodecfg_word(8), nil, n + "word 8 is nil")
end

# test_single_warnings
def test_single_warnings()
    var n = "test_single_warnings: "
    var c = new()
    feed(c, FR_CFG_BT_PIN)                           # bluetooth on, with a PIN
    harness.eq(m.ml_nodecfg_warnings(c), m.ML_NW_BLUETOOTH_ON, n + "bt on")
    var l = m.ml_nodecfg_list(m.ML_NW_BLUETOOTH_ON, 160)
    harness.eq(l["count"], 1, n + "one word")
    harness.eq(l["text"], "bluetooth_on", n + "the word")

    c = new()
    feed(c, FR_MOD_SF_CLIENT)                        # S&F on but not a server
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "sf client")

    c = new()
    feed(c, FR_CFG_REBC_NONE)                        # rebroadcast NONE, role CLIENT
    harness.eq(m.ml_nodecfg_warnings(c), m.ML_NW_NO_REBROADCAST, n + "rebroadcast none")

    c = new()
    feed(c, FR_CFG_MUTE)                             # role CLIENT_MUTE
    harness.eq(m.ml_nodecfg_warnings(c), m.ML_NW_NO_REBROADCAST, n + "client mute")

    # an empty mask is an empty string, and a tiny buffer is still safe
    l = m.ml_nodecfg_list(0, 160)
    harness.eq(l["count"], 0, n + "empty mask count")
    harness.eq(l["text"], "", n + "empty mask text")
    # a word that does not fit whole is left out (the C's tiny buffer is 16 bytes)
    l = m.ml_nodecfg_list(0xFF, 16)
    harness.eq(l["count"], 8, n + "tiny: still counts 8")
    harness.eq(l["text"], "bluetooth_on", n + "tiny: the first word only")
    l = m.ml_nodecfg_list(0xFF, 8)
    harness.eq(l["count"], 8, n + "cap 8: counts 8")
    harness.eq(l["text"], "", n + "cap 8: nothing fits")
    harness.eq(m.ml_nodecfg_list(0xFF, 0)["count"], 0, n + "cap 0")
    # the edges of the fit: "bluetooth_on" is 12 characters, so it needs cap 13
    harness.eq(m.ml_nodecfg_list(0xFF, 13)["text"], "bluetooth_on", n + "cap 13 fits it")
    harness.eq(m.ml_nodecfg_list(0xFF, 12)["text"], "", n + "cap 12 does not")
end

# test_a_section_never_received_is_never_warned
def test_a_section_never_received_is_never_warned()
    var n = "test_a_section_never_received_is_never_warned: "
    # the bluetooth section alone must not make anything else warn, and a node that only sent a
    # device section says nothing about wifi / mqtt
    var c = new()
    feed(c, FR_CFG_ROUTER)
    harness.eq(c.seen, m.ML_NC_DEVICE, n + "only device seen")
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "no warnings")
    harness.eq(c.fw, "", n + "no firmware")

    # fields set by hand without the seen bit are ignored
    c.mqtt_enabled = true
    c.sf_enabled = true
    c.sf_server = true
    c.wifi_enabled = true
    c.bt_enabled = true
    c.admin_channel_enabled = true
    c.is_power_saving = true
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "fields without seen bits")
end

# test_firmware_version_cap_and_charset
def test_firmware_version_cap_and_charset()
    var n = "test_firmware_version_cap_and_charset: "
    var c = new()
    harness.ok(feed(c, FR_META_LONG), n + "long")
    harness.eq(size(c.fw), m.ML_NC_FW_MAX, n + "24 characters")
    harness.eq(c.fw, "2.8.1.0123456789abcdef01", n + "cut text")

    # control bytes become '?': the string goes into JSON
    var meta = bytes("6a050a03610162")
    c = new()
    harness.ok(feed(c, meta), n + "control byte")
    harness.eq(c.fw, "a?b", n + "a?b")
    # bytes from 0x7F up as well
    c = new()
    harness.ok(feed(c, bytes("6a050a03617f62")), n + "DEL")
    harness.eq(c.fw, "a?b", n + "DEL is ?")
    c = new()
    harness.ok(feed(c, bytes("6a050a0361e962")), n + "high byte")
    harness.eq(c.fw, "a?b", n + "high byte is ?")
end

# test_unknown_variants_and_fields_are_skipped
def test_unknown_variants_and_fields_are_skipped()
    var n = "test_unknown_variants_and_fields_are_skipped: "
    # FromRadio field 19 (a variant newer than the protobufs), a packet (2) and my_info (3):
    # not ours, not an error, nothing changes
    var other = bytes("9a01020801" "120208011a020801")
    var c = new()
    feed(c, FR_CFG_POWER)
    var before = c.to_map()
    harness.ok(feed(c, other), n + "other variants")
    harness.eq(c.to_map(), before, n + "nothing changed")

    # an unknown Config variant (field 99) beside a known one: skipped by tag
    var cfg = bytes("2a07" "9a06020801" "1a00")       # 99, then 3: {}
    c = new()
    harness.ok(feed(c, cfg), n + "unknown config variant")
    harness.eq(c.seen, m.ML_NC_POWER, n + "only power seen")
end

# test_malformed_frames_are_refused_and_not_kept
def test_malformed_frames_are_refused_and_not_kept()
    var n = "test_malformed_frames_are_refused_and_not_kept: "
    # every truncation of a frame: a variant that did not parse completely commits nothing
    var complete = 0
    for k: 0 .. size(FR_CFG_SEC) - 1
        var c = new()
        var part = (k == 0) ? bytes() : FR_CFG_SEC[0 .. k - 1]
        var ok = feed(c, part)
        if !ok
            harness.eq(c.seen, 0, n + "truncated at " + str(k) + ": nothing seen")
            harness.ok(!c.admin_channel_enabled, n + "truncated at " + str(k) + ": nothing kept")
        else
            complete += 1
        end
    end
    harness.eq(complete, 1, n + "only the empty frame is a prefix that parses")

    # power.is_power_saving sent as a fixed32: not the field we know, skipped
    var wt = bytes("2a071a050d01000000")
    var c = new()
    harness.ok(feed(c, wt), n + "fixed32")
    harness.eq(c.seen, m.ML_NC_POWER, n + "power seen")
    harness.ok(!c.is_power_saving, n + "not read")

    harness.ok(!feed(c, bytes("2b")), n + "wire type 3")
    harness.ok(!feed(c, bytes("0001")), n + "field 0")
    harness.ok(feed(c, nil), n + "empty frame (the C's NULL, 0)")
    harness.ok(feed(c, bytes()), n + "empty bytes")

    # the variants before a malformed one stay (the C commits per variant)
    c = new()
    harness.ok(!feed(c, FR_CFG_ROUTER + bytes("2b")), n + "good variant, then a group")
    harness.eq(c.role, 2, n + "the good variant was kept")
    # a bad variant after a good one in the same frame: the bad one is dropped
    c = new()
    harness.ok(!feed(c, FR_CFG_ROUTER + bytes("2a03" "1a0508")), n + "second variant cut short")
    harness.eq(c.seen, m.ML_NC_DEVICE, n + "device kept, power dropped")
    # a nested cut: the config variant is whole but the section inside it is not
    c = new()
    harness.ok(!feed(c, bytes("2a031a0108")), n + "section cut inside a variant")
    harness.eq(c.seen, 0, n + "nothing kept")
    # a varint role beyond a byte is clamped to 255
    c = new()
    harness.ok(!feed(c, bytes("2a030a0108")), n + "varint missing its value")
    c = new()
    harness.ok(feed(c, bytes("2a050a03088002")), n + "role 256")
    harness.eq(c.role, 255, n + "role clamps to 255")
    # the same field twice: the last one wins; an unknown sub-field is skipped
    c = new()
    harness.ok(feed(c, bytes("2a080a060801" "0802" "3001")), n + "role twice")
    harness.eq(c.role, 2, n + "last wins")
    harness.eq(c.rebroadcast_mode, 1, n + "rebroadcast")
end

# test_a_later_section_replaces_an_earlier_one
def test_a_later_section_replaces_an_earlier_one()
    var n = "test_a_later_section_replaces_an_earlier_one: "
    var c = new()
    feed(c, FR_CFG_BT_NOPIN)
    harness.ok(c.bt_enabled, n + "bt on")
    feed(c, FR_CFG_BT_OFF)                           # the next handshake: bt off
    harness.ok(!c.bt_enabled, n + "bt off")
    harness.eq(c.bt_mode, 0, n + "mode cleared")
    harness.eq(m.ml_nodecfg_warnings(c), 0, n + "no warnings")
end

# the ready line of mesh_link_node.c (ml_node_ready)
def test_ready_line()
    var n = "ready_line: "
    var c = new()
    harness.eq(m.ready_line(c), "node firmware ?, 0 configuration warnings", n + "nothing")
    feed(c, FR_META)
    feed(c, FR_CFG_BT_PIN)
    harness.eq(m.ready_line(c),
               "node firmware 2.8.1.abc1234, 1 configuration warning: bluetooth_on", n + "one")
    feed(c, FR_CFG_WIFI)
    harness.eq(m.ready_line(c),
               "node firmware 2.8.1.abc1234, 2 configuration warnings: bluetooth_on,wifi_on",
               n + "two")
end

test_quiet_node_has_no_warnings()
test_each_section_decodes()
test_all_warnings_and_their_words()
test_single_warnings()
test_a_section_never_received_is_never_warned()
test_firmware_version_cap_and_charset()
test_unknown_variants_and_fields_are_skipped()
test_malformed_frames_are_refused_and_not_kept()
test_a_later_section_replaces_an_earlier_one()
test_ready_line()
