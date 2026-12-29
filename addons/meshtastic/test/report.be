# Tests of report.be: the telemetry frame codec.
# Ported from host_test/main/test_report.c and test_report_vectors.h (volt-build
# meatpi-components 948d020), 2026-12-27. The cases that frame the report as a ToRadio packet
# (test_report_on_port_256_byte_exact, _hop_limit_7_, _pki_byte_exact,
# test_routing_error_from_real_payloads) test mesh_link_pb.c, which is proto.be's, not this
# module's; they are ported with proto.be. The extra cases below the C ones check the
# rounding, the markers and the strtod rules that the C leaves to the Reference codec.
var m = harness.source("report.be")

var REP_SPEC = "SW_SOC/0.1,FUEL/0.5,SW_RANGE_KM/0.1,RANGE/0.1,HV_V/0.1," +
    "HV_A/0.1,HV_HEALTH/1,battery.voltage/0.01,SW_CORD/1," +
    "SW_CHGRSTAT/1,SW_PORTDOOR/1,AC_C_V/1,AC_C_C/0.1," +
    "CHG_WALL_KWH/0.01,BATT_TEMP/1,AmbientAirTemp/1," +
    "EngineCoolantTemp/1,HV_HEATER_PCT/1,TIRE_LF/0.1,TIRE_RF/0.1," +
    "TIRE_LR/0.1,TIRE_RR/0.1,LOCK_B1/1,SW_PWRMODE/1,SW_HVPROP/1," +
    "SW_REMSTART/1,SW_CLNTHTR_ST/1,SPEED/1,ODOMETER/1/4"
var REP_HASH = 0x52da
var REP_SEQ = 0xBEEF
var REP_EPOCH = 1796877056
var REP_FRAME = bytes(
    "5701da52efbe002b1a6b010000e803013c7d00020062010400460f050085ff06"
    "0048000700ed0408000100090004000b00f0000c0036000e00f8ff12fe680115"
    "007f011b00ff7f1cff523d0100")

# the same readings the reference encoded: name -> [value, age_s]; 4294967295 = unknown age
var READINGS = {
    "SW_SOC": [100.0008, 0], "FUEL": [62.5, 3600], "SW_RANGE_KM": [35.40625, 0],
    "HV_V": [391.04, 0], "HV_A": [-12.35, 0], "HV_HEALTH": [72.0, 0],
    "battery.voltage": [12.605, 0], "SW_CORD": [1.0, 0], "SW_CHGRSTAT": [4.0, 0],
    "AC_C_V": [240.0, 0], "AC_C_C": [5.4, 0], "BATT_TEMP": [-7.5, 0],
    "TIRE_LF": [35.9724, 999999], "TIRE_RR": [38.2932, 0],
    "SPEED": [99999.0, 0],                       # clamps to int16
    "ODOMETER": [81234.0, 4294967295]            # unknown age
}

def get(name)
    return READINGS.find(name)                   # nil: no reading, left out
end

def parse(spec, maxp)
    return m.ml_rep_parse(spec, maxp)
end

# test_report_spec_and_hash
def test_report_spec_and_hash()
    var r = parse(REP_SPEC, 210)
    harness.ok(r["ok"], "test_report_spec_and_hash: parses")
    var d = r["d"]
    harness.eq(d["n"], 29, "test_report_spec_and_hash: 29 fields")
    harness.eq(d["hash"], REP_HASH, "test_report_spec_and_hash: hash")
    harness.eq(d["f"][7]["name"], "battery.voltage", "test_report_spec_and_hash: name 7")
    harness.eq(d["f"][28]["size"], 4, "test_report_spec_and_hash: the /4 field")
    harness.eq(d["f"][0]["size"], 2, "test_report_spec_and_hash: a 2-byte field")

    # spaces do not change the hash
    var d2 = parse("SW_SOC/0.1, FUEL/0.5", 210)
    harness.ok(d2["ok"], "test_report_spec_and_hash: spaces parse")
    var d3 = parse("SW_SOC/0.1,FUEL/0.5", 210)
    harness.ok(d3["ok"], "test_report_spec_and_hash: no spaces parse")
    harness.eq(d3["d"]["hash"], d2["d"]["hash"], "test_report_spec_and_hash: spaces, same hash")
end

# test_report_frame_byte_exact
def test_report_frame_byte_exact()
    var d = parse(REP_SPEC, 210)["d"]
    var out = m.ml_rep_build(d, REP_SEQ, REP_EPOCH, 1, get, 256)
    harness.eq(size(out), size(REP_FRAME), "test_report_frame_byte_exact: length")
    harness.ok(out == REP_FRAME, "test_report_frame_byte_exact: bytes " + out.tohex())

    # too small a buffer: nothing half-built
    harness.eq(size(m.ml_rep_build(d, 0, 0, 0, get, 20)), 0, "test_report_frame_byte_exact: cap 20")
    harness.eq(size(m.ml_rep_build(d, 0, 0, 0, get, 5)), 0, "test_report_frame_byte_exact: cap 5")
end

# test_report_spec_refusals
def test_report_spec_refusals()
    var c = "test_report_spec_refusals: "
    harness.ok(!parse("SW_SOC", 210)["ok"], c + "no resolution")
    harness.ok(!parse("/0.1", 210)["ok"], c + "no name")
    harness.ok(!parse("A/0", 210)["ok"], c + "resolution 0")
    harness.ok(!parse("A/-1", 210)["ok"], c + "resolution -1")
    harness.ok(!parse("A/x", 210)["ok"], c + "resolution x")
    harness.ok(!parse("A/1/3", 210)["ok"], c + "size suffix 3")

    # 41 fields
    var many = ""
    for i: 0 .. 40
        many += (i ? "," : "") + "A" + str(i % 10) + "/1"
    end
    harness.ok(!parse(many, 1000)["ok"], c + "41 fields")

    # more than one packet can hold: 29 fields need 11 + 28*4 + 6 = 129
    harness.ok(!parse(REP_SPEC, 128)["ok"], c + "129 bytes needed, 128 held")
    harness.ok(parse(REP_SPEC, 129)["ok"], c + "129 held")

    # empty = a header-only report
    var e = parse("", 210)
    harness.ok(e["ok"], c + "empty parses")
    harness.eq(e["d"]["n"], 0, c + "empty has no fields")
end

# the C's error sentences, from the C source
def test_report_error_sentences()
    var c = "error sentences: "
    harness.eq(parse(nil, 210)["err"], "no spec", c + "nil")
    harness.eq(parse("A/1,B", 210)["err"], "field 2: NAME/resolution[/4]", c + "field 2")
    harness.eq(parse("/1", 210)["err"], "field 1: NAME/resolution[/4]", c + "empty name")
    harness.eq(parse("A234567890123456789012345678901234/1", 210)["err"],
               "field 1: NAME/resolution[/4]", c + "name of 34")
    harness.ok(parse("A2345678901234567890123456789012/1", 210)["ok"] == false,
               c + "name of 32 is too long (C: >= 32)")
    harness.ok(parse("A234567890123456789012345678901/1", 210)["ok"], c + "name of 31")
    harness.eq(parse("AB/0", 210)["err"], "AB: resolution must be > 0", c + "res 0")
    harness.eq(parse("AB/1/3", 210)["err"], "AB: size suffix is /4", c + "suffix")
    harness.eq(parse("AB/1/4/5", 210)["err"], "AB: size suffix is /4", c + "suffix 4/5")
    harness.eq(parse("AB/1/", 210)["err"], "AB: size suffix is /4", c + "empty suffix")
    harness.eq(parse(REP_SPEC, 128)["err"], "29 fields need up to 129 bytes, one packet holds 128",
               c + "too big")
    var many = ""
    for i: 0 .. 40
        many += (i ? "," : "") + "A" + str(i % 10) + "/1"
    end
    harness.eq(parse(many, 1000)["err"], "more than 40 fields", c + "41 fields")
    harness.eq(m.ml_report_port_refused(257)["err"],
               "report_port 257 is Meshtastic's ATAK_FORWARDER; " +
               "use 256 (PRIVATE_APP) or 258 to 511",
               c + "port 257")
    harness.ok(m.ml_report_port_refused(257)["refused"], c + "257 refused")
    harness.ok(!m.ml_report_port_refused(256)["refused"], c + "256 ok")
    harness.ok(!m.ml_report_port_refused(258)["refused"], c + "258 ok")
    harness.ok(!m.ml_report_port_refused(511)["refused"], c + "511 ok")
end

# strtod's reading of the resolution, beyond the C's own cases
def test_report_resolution_text()
    var c = "resolution text: "
    harness.eq(parse("A/0.1", 210)["d"]["f"][0]["res"], 0.1, c + "0.1")
    harness.eq(parse("A/.5", 210)["d"]["f"][0]["res"], 0.5, c + ".5")
    harness.eq(parse("A/5.", 210)["d"]["f"][0]["res"], 5.0, c + "5.")
    harness.eq(parse("A/+2", 210)["d"]["f"][0]["res"], 2.0, c + "+2")
    harness.eq(parse("A/1e-2", 210)["d"]["f"][0]["res"], 1.0 / 100.0, c + "1e-2")
    harness.eq(parse("A/1E2", 210)["d"]["f"][0]["res"], 100.0, c + "1E2")
    harness.eq(parse("A/0x10", 210)["d"]["f"][0]["res"], 16.0, c + "hex 0x10")
    harness.eq(parse("A/0x1p-1", 210)["d"]["f"][0]["res"], 0.5, c + "hex 0x1p-1")
    harness.ok(parse("A/inf", 210)["ok"], c + "inf is > 0 and accepted")
    harness.ok(!parse("A/nan", 210)["ok"], c + "nan refused")
    harness.ok(!parse("A/1e", 210)["ok"], c + "1e: text left over")
    harness.ok(!parse("A/1x", 210)["ok"], c + "1x: text left over")
    harness.ok(!parse("A/0x", 210)["ok"], c + "0x: text left over")
    harness.ok(!parse("A/", 210)["ok"], c + "empty resolution")
    harness.ok(!parse("A/-0", 210)["ok"], c + "-0")
    harness.ok(!parse("A/.", 210)["ok"], c + "lone point")
    # commas with nothing between them are skipped, as strtok does
    harness.eq(parse(",A/1,,B/1,", 210)["d"]["n"], 2, c + "empty items skipped")
    harness.eq(parse(",", 210)["d"]["n"], 0, c + "only a comma")
    harness.ok(!parse(",", 10)["ok"], c + "only a comma, max_payload 10 < header")
end

# rounding, clamping and the markers
def test_report_rounding_and_markers()
    var inf = 1e308 * 10.0
    var nan = inf - inf
    var c = "rounding: "
    var d = parse("A/1,B/1,C/0.1/4,D/1/4,E/1", 210)["d"]
    var rows = {}
    def g(name)
        return rows.find(name)
    end
    def one(v, spec, age)
        var dd = parse(spec, 210)["d"]
        rows = {"A": [v, age == nil ? 0 : age]}
        return m.ml_rep_build(dd, 0, 0, 0, g, 256)
    end
    harness.eq(one(2.5, "A/1", nil)[13 .. 14].tohex(), "0300", c + "2.5 -> 3")
    harness.eq(one(-2.5, "A/1", nil)[13 .. 14].tohex(), "FDFF", c + "-2.5 -> -3")
    harness.eq(one(1.5, "A/1", nil)[13 .. 14].tohex(), "0200", c + "1.5 -> 2")
    harness.eq(one(0.4999, "A/1", nil)[13 .. 14].tohex(), "0000", c + "0.4999 -> 0")
    harness.eq(one(-0.4, "A/1", nil)[13 .. 14].tohex(), "0000", c + "-0.4 -> 0")
    harness.eq(one(40000, "A/1", nil)[13 .. 14].tohex(), "FF7F", c + "int 40000 clamps to 32767")
    harness.eq(one(-40000, "A/1", nil)[13 .. 14].tohex(), "0180", c + "-40000 clamps to -32767")
    harness.eq(one(3000000000.0, "A/1/4", nil)[13 .. 16].tohex(), "FFFFFF7F", c + "int32 clamp")
    harness.eq(one(-3000000000.0, "A/1/4", nil)[13 .. 16].tohex(), "01000080", c + "int32 -clamp")
    harness.eq(one(1e300, "A/1e-300", nil)[13 .. 14].tohex(), "FF7F", c + "q = inf clamps")
    harness.eq(one(5, "A/inf", nil)[13 .. 14].tohex(), "0000", c + "res inf gives 0")
    # age markers: minutes, 254 = 254+, 255 = unknown
    harness.eq(one(1, "A/1", 59)[12], 0, c + "59 s = 0 min")
    harness.eq(one(1, "A/1", 60)[12], 1, c + "60 s = 1 min")
    harness.eq(one(1, "A/1", 253 * 60 + 59)[12], 253, c + "253 min")
    harness.eq(one(1, "A/1", 254 * 60)[12], 254, c + "254 min")
    harness.eq(one(1, "A/1", 99999999)[12], 254, c + "far past 254")
    harness.eq(one(1, "A/1", 4294967295)[12], 255, c + "unknown (UINT32_MAX)")
    harness.eq(one(1, "A/1", -1)[12], 255, c + "negative age = unknown")
    harness.eq(one(1, "A/1", false)[12], 255, c + "no age = unknown")
    # readings that are not finite numbers are left out
    harness.eq(size(one(nan, "A/1", nil)), 11, c + "NaN left out")
    harness.eq(size(one(inf, "A/1", nil)), 11, c + "inf left out")
    harness.eq(size(one(-inf, "A/1", nil)), 11, c + "-inf left out")
    harness.eq(size(one("x", "A/1", nil)), 11, c + "text left out")
    # header fields wrap as the C's uint16 / uint32 casts do
    var dd = parse("A/1", 210)["d"]
    rows = {}
    var h = m.ml_rep_build(dd, 0x1BEEF, 0x1FFFFFFFF, 0x1FF, g, 256)
    harness.eq(h.tohex(), "5701" + "ABD6" + "EFBE" + "FFFFFFFF" + "FF", c + "header wrap")
    harness.eq(size(m.ml_rep_build(dd, 0, 0, 0, nil, 256)), 11, c + "no getter: header only")
    # exactly full: the 4-byte entry fits at cap 15, not at 14
    rows = {"A": [1, 0]}
    harness.eq(size(m.ml_rep_build(dd, 0, 0, 0, g, 15)), 15, c + "cap 15 fits")
    harness.eq(size(m.ml_rep_build(dd, 0, 0, 0, g, 14)), 0, c + "cap 14 does not")
    harness.eq(size(m.ml_rep_build(dd, 0, 0, 0, g, 11)), 0, c + "cap 11, an entry did not fit")
    harness.eq(size(m.ml_rep_build(d, 0, 0, 0, nil, 11)), 11, c + "cap 11, nothing to send")
    harness.eq(size(m.ml_rep_build(d, 0, 0, 0, nil, 10)), 0, c + "cap 10 under the header")
end

# ml_rep_crc16: CRC-16/CCITT-FALSE
def test_report_crc16()
    harness.eq(m.ml_rep_crc16("123456789"), 0x29B1, "crc16: the check value")
    harness.eq(m.ml_rep_crc16(bytes("")), 0xFFFF, "crc16: empty")
    harness.eq(m.ml_rep_crc16(bytes().fromstring("123456789")), 0x29B1, "crc16: bytes")
    var big = bytes()
    for i: 0 .. 5999
        big.add(i & 0xFF, 1)
    end
    var c1 = m.ml_rep_crc16(big)
    harness.eq(c1, crc("ccitt16", big[4096 .. 5999], crc("ccitt16", big[0 .. 4095])),
               "crc16: over 4 KB chains")
end

test_report_spec_and_hash()
test_report_frame_byte_exact()
test_report_spec_refusals()
test_report_error_sentences()
test_report_resolution_text()
test_report_rounding_and_markers()
test_report_crc16()
