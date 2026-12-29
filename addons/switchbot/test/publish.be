# switchbot 0.3.0: readings go into the car-value table as <name>_TEMP, _HUM
# and _BATT, each with its own switch (send_temp, send_hum, send_batt), gone 15
# minutes after the last reading and when the add-on stops
if !harness.has_ble() || !harness.has_publish() return end
var FLAGS = "02 01 06 "
var FRIDGE = FLAGS + "0E FF 69 09 AA BB CC 00 00 02 00 00 05 83 46 " +
             "09 16 3D FD 77 00 64 05 83 46"

def pub(n)
  var p = harness.published(n)
  return p == nil ? nil : p[0]
end

harness.publish_reset()
harness.restart({"dev1": "fridge"})
harness.ble_adv({"addr": "aa:bb:cc:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.eq(pub("FRIDGE_TEMP"), 3.5)
harness.eq(harness.published("FRIDGE_TEMP")[1], "°C", "the unit")
harness.eq(pub("FRIDGE_HUM"), 70)
harness.eq(pub("FRIDGE_BATT"), 100)

# a thermometer that goes quiet: its values are gone after 15 minutes
harness.advance(898000)
harness.eq(pub("FRIDGE_TEMP"), 3.5, "still there at 14:59")
harness.advance(3000)
harness.eq(pub("FRIDGE_TEMP"), nil, "gone after 15 minutes")

# temperature only
harness.clear()
harness.publish_reset()
harness.restart({"dev1": "fridge", "send_hum": false, "send_batt": false})
harness.eq(pub("FRIDGE_TEMP"), nil, "the stop removed the old values")
harness.ble_adv({"addr": "aa:bb:cc:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.eq(pub("FRIDGE_TEMP"), 3.5, "temperature on")
harness.eq(pub("FRIDGE_HUM"), nil, "humidity off")
harness.eq(pub("FRIDGE_BATT"), nil, "battery off")

# humidity only
harness.clear()
harness.publish_reset()
harness.restart({"dev1": "fridge", "send_temp": false, "send_batt": false})
harness.ble_adv({"addr": "aa:bb:cc:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.eq(pub("FRIDGE_TEMP"), nil, "temperature off")
harness.eq(pub("FRIDGE_HUM"), 70, "humidity on")

# all off: nothing goes into the table; its own values still update
harness.clear()
harness.publish_reset()
harness.restart({"dev1": "fridge", "send_temp": false, "send_hum": false, "send_batt": false})
harness.ble_adv({"addr": "aa:bb:cc:00:00:02", "rssi": -60, "data": FRIDGE})
harness.advance(500)
harness.eq(pub("FRIDGE_TEMP"), nil, "all off")
harness.eq(harness.value("switchbot.last"), "FRIDGE 3.5 C 70 %", "its own values still update")
