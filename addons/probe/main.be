# probe: writes what a device offers into files in its SD folder
# (/sd/addons/probe/), for remote diagnostics. Download them from the
# File Manager and send them.
#
# usb.json: what is plugged into the USB port (written at start and by the
# action usb_report). ble.json: the services and characteristics of the
# Bluetooth device in the setting ble_addr ("aa:bb:cc:dd:ee:ff", with
# " random" at the end for a random address), written by the action
# ble_report. It reads nothing from the device and writes nothing to it:
# discovery only.
import json
import string

def stamp() return {"uptime_ms": millis(), "probe": "0.2.0"} end

def save(name, m)
    if !sd.write(name, json.dump(m))
        log("could not write " + name + ": " + str(sd.error()))
        return false
    end
    log("wrote " + name)
    return true
end

def usb_report()
    var m = stamp()
    m["usb"] = usb.devices()
    save("usb.json", m)
end

var busy = false

def ble_done(m)
    busy = false
    ble.disconnect()
    save("ble.json", m)
end

def ble_report()
    var cfg = settings()
    var addr = cfg["ble_addr"]
    if addr == nil || size(addr) < 17
        log("ble_report: no device address. In the settings, press Find device, "
            "tap the device and press Save, then restart the add-on")
        return
    end
    if busy log("ble_report: one is running already") return end
    var m = stamp()
    m["address_type"] = string.find(string.tolower(addr), "random") > 0 ? "random" : "public"
    busy = true
    var go = ble.connect(addr, {}, def (ok, info)   # addr may end in " random"
        if !ok
            m["error"] = "connect: " + str(info)
            ble_done(m)
            return
        end
        m["mtu"] = info["mtu"]
        if !ble.services(def (list, err, more)
            if list == nil
                m["error"] = "services: " + str(err)
            else
                m["services"] = list
                m["more"] = more
            end
            ble_done(m)
        end)
            m["error"] = "services refused (see the log)"
            ble_done(m)
        end
    end)
    if !go
        busy = false
        log("ble_report: the connect was refused (see the line above)")
    end
end

on_action("usb_report", def (a) usb_report() end)
on_action("ble_report", def (a) ble_report() end)
usb_report()
