# switchbot 0.3.0: decodes the manufacturer data (below and above zero), takes
# the battery from service data, fills rows without an address in the order
# heard, keeps a configured address on its row, ignores other companies'
# devices, and leaves out rows with no name or a name or address twice
if !harness.has_ble() || !harness.has_publish() return end
var FLAGS = "02 01 06 "
# company 2409 (69 09), a device address, 2 bytes, then -19.6 C, 56 %
var FREEZER = FLAGS + "0E FF 69 09 AA BB CC 00 00 01 00 00 06 13 38"
# +3.5 C, 70 %, and service data FD3D: model w, battery 100
var FRIDGE = FLAGS + "0E FF 69 09 AA BB CC 00 00 02 00 00 05 83 46 " +
             "09 16 3D FD 77 00 64 05 83 46"
var OTHER = FLAGS + "0E FF 4C 00 AA BB CC 00 00 03 00 00 05 83 46"

def pub(n)
  var p = harness.published(n)
  return p == nil ? nil : p[0]
end

# the default list: one row, SWITCHBOT_1, no address
harness.publish_reset()
harness.eq(harness.ble_scanning(), (harness.ble_share() ? "addons" : "addon:switchbot"), "scans at start")
harness.eq(harness.call("name_list"), ["SWITCHBOT_1"], "one row by default")
harness.ble_adv({"addr": "aa:bb:cc:00:00:01", "rssi": -80, "data": FREEZER})
harness.advance(500)
harness.ble_adv({"addr": "AA:BB:CC:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.ble_adv({"addr": "aa:bb:cc:00:00:03", "rssi": -40, "data": OTHER})
harness.advance(500)
harness.eq(pub("SWITCHBOT_1_TEMP"), -19.6, "below zero, the first heard")
harness.eq(pub("SWITCHBOT_1_HUM"), 56)
harness.eq(pub("SWITCHBOT_1_BATT"), nil, "no service data, no battery")
harness.eq(harness.call("slot_list"), ["aa:bb:cc:00:00:01"], "the second has no row")
harness.eq(harness.value("switchbot.devices"), "1")
harness.eq(harness.value("switchbot.last"), "SWITCHBOT_1 -19.6 C 56 %")
harness.expect_log("switchbot: SWITCHBOT_1 is ..00:01")

# a configured address keeps its row; the other thermometer takes a free one
harness.clear()
harness.publish_reset()
harness.restart({"dev1": "fridge", "dev2": "Freezer  AA:BB:CC:00:00:01 ", "dev5": "spare"})
harness.ble_adv({"addr": "aa:bb:cc:00:00:01", "rssi": -80, "data": FREEZER})
harness.advance(500)
harness.ble_adv({"addr": "aa:bb:cc:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.eq(harness.call("name_list"), ["FRIDGE", "FREEZER", "SPARE"], "gaps in the list are fine")
harness.eq(pub("FREEZER_TEMP"), -19.6, "configured row")
harness.eq(pub("FRIDGE_TEMP"), 3.5, "above zero, first free row")
harness.eq(pub("FRIDGE_BATT"), 100, "battery from service data")
harness.eq(harness.call("counts"), [1, 1, 0])
harness.eq(harness.value("switchbot.devices"), "2")

# no name, a name twice, an address twice: left out, each said once
harness.clear()
harness.restart({"dev1": "A aa:bb:cc:00:00:01", "dev2": "a", "dev3": "B AA:BB:CC:00:00:01",
                 "dev4": "-- aa:bb:cc:00:00:09", "dev5": "C"})
harness.eq(harness.call("name_list"), ["A", "C"])
harness.expect_log("switchbot: row 2 left out (no name, or a name or address twice)")
harness.expect_log("switchbot: row 3 left out (no name, or a name or address twice)")
harness.expect_log("switchbot: row 4 left out (no name, or a name or address twice)")

# all 16 rows
harness.clear()
var all = {}
for i: 1 .. 16 all["dev" + str(i)] = "T" + str(i) end
harness.restart(all)
harness.eq(size(harness.call("name_list")), 16, "16 rows")
harness.eq(harness.state()["state"], "running")
