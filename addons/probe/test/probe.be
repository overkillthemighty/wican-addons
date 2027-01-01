# probe 0.2.0: usb.json at start, ble.json by the action ble_report; a report
# without an address only says so; a failed connect is written as an error
if !harness.has_usb_info() || !harness.has_ble_services() return end
import json

var A = "aa:bb:cc:00:00:31"
harness.usb_device({"vid": 0x239a, "pid": 4405, "dev_class": 0xef})
harness.restart()
harness.advance(100)
harness.expect_log("wrote usb.json")

# no address set: nothing written, the log says why
harness.eq(harness.action("ble_report"), "ok")
harness.advance(100)
harness.expect_log("no device address")

# with the address: connect, discover, write, disconnect
harness.ble_peer(A, {"services": {"180F": {"2A19": "5a"}}})
harness.restart({"ble_addr": A})
harness.advance(100)
harness.eq(harness.action("ble_report"), "ok")
harness.advance(2000)
harness.expect_log("wrote ble.json")

# a picked random address keeps its suffix and still connects
var R = "aa:bb:cc:00:00:32"
harness.ble_peer(R, {"services": {"180F": {"2A19": "5a"}}})
harness.restart({"ble_addr": R + " random"})
harness.advance(100)
harness.eq(harness.action("ble_report"), "ok")
harness.advance(2000)
harness.expect_log("wrote ble.json")
