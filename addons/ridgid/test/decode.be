# decode.be: the layouts of the battery's values (synthetic bytes built from
# the published layouts, not captured from a pack).
var D = harness.source("decode.be")

# BATTERY_PACK_CURRENT_STATE: 25 C, 20.100 V, 7200 A*s, 3 LEDs, 36000 s,
# 266 mA, taper 250
var st = bytes("19" + "4E84" + "00001C20" + "03" + "00008CA0" + "0000010A" + "FA")
var s = D.state(st)
harness.eq(s["temp_c"], 25, "temperature")
harness.eq(s["volts"], 20.1, "volts")
harness.eq(s["amp_hours"], 2.0, "amp hours")
harness.eq(s["leds"], 3, "leds")
harness.eq(s["hours"], 10.0, "hours")
harness.eq(s["amps"], 0.266, "amps")
harness.eq(s["constant_current"], true, "taper 250: CC")
harness.eq(s["soc"], 90, "20.100 V: 60 + 1026/1390*40, rounded")

# negative temperature and current
s = D.state(bytes("F6" + "4A38" + "00000000" + "01" + "00000000" + "FFFFF830" + "10"))
harness.eq(s["temp_c"], -10, "a negative temperature")
harness.eq(s["amps"], -2.0, "a negative current")
harness.eq(s["constant_current"], false, "taper 16: CV")
harness.eq(D.state(bytes("1900")), nil, "too short")
harness.eq(D.state("x"), nil, "not bytes")

# the charge curve
harness.eq(D.soc_from_mv(14000), 0)
harness.eq(D.soc_from_mv(15000), 0)
harness.eq(D.soc_from_mv(16899), 20)
harness.eq(D.soc_from_mv(18667), 50)
harness.eq(D.soc_from_mv(18870), 55, "halfway between 50 and 60")
harness.eq(D.soc_from_mv(20464), 100)
harness.eq(D.soc_from_mv(21000), 100)

# PACK_MODE_AND_PACK_STATUS: lock 1, mode 2 (charging); flags bits 10 and 7
var m = D.mode(bytes("12" + "8004" + "00" + "65000000"))
harness.eq(m["mode"], 2)
harness.eq(m["mode_name"], "charging")
harness.eq(m["charge_complete"], true, "bit 10")
harness.eq(m["below_10"], true, "bit 7")
harness.eq(m["asleep"], false, "bit 14")
m = D.mode(bytes("09" + "0040" + "00" + "00000000"))
harness.eq(m["mode_name"], "unknown", "mode 9")
harness.eq(m["asleep"], true, "bit 14")
harness.eq(D.mode(bytes("01")), nil, "too short")

# cycles: bytes 14..15
harness.eq(D.cycles(bytes("0000000000000000000000000000" + "012C")), 300)
harness.eq(D.cycles(bytes("00")), nil)
