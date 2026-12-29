# main.be: the cost of a whole radio handshake, about 1.7 KB in 45 frames, shaped like
# the configuration a Meshtastic 2.x node sends after want_config. Contents are made up.
# The engine hands on_data at most 1024 bytes a call, so the busiest call holds 1 KB.
def rep(t, n) var o = "" for i: 1 .. n o += t end return o end

var ME = 0x22222222
var WANT_NO_NODES = 69420
var s_id = 1000

# ---- a protobuf encoder: [field, value] pairs; an int is a varint, a string or bytes
# is length-delimited, a list is a nested message
def msg(fields)
    var b = bytes()
    for f: fields
        var v = f[1]
        if isinstance(v, list)
            var inner = msg(v)
            wire.put_tag(b, f[0], 2) wire.put_varint(b, size(inner)) b .. inner
        elif type(v) == "string" || isinstance(v, bytes)
            var inner = (type(v) == "string") ? bytes().fromstring(v) : v
            wire.put_tag(b, f[0], 2) wire.put_varint(b, size(inner)) b .. inner
        else
            wire.put_tag(b, f[0], 0) wire.put_varint(b, v)
        end
    end
    return b
end
# a FromRadio frame: id, then one variant
def frame(field, inner)
    s_id += 1
    var body = msg([[1, s_id], [field, inner]])
    var f = bytes("94C3")
    f.add(size(body), -2)
    return f .. body
end

def handshake()
    var h = bytes()
    # my_info: node, reboots, min app version, device id, pio env, nodedb count
    h .. frame(3, [[1, ME], [8, 12], [11, 30200], [12, bytes(rep("5a", 16))],
                   [13, "tbeam-s3-core"], [15, 1]])
    # our own node_info: user (id, names, hw, role, public key), metrics, last heard
    h .. frame(4, [[1, ME], [2, [[1, "!22222222"], [2, "Test car node"], [3, "TCN"],
                                 [5, 43], [7, 0], [8, bytes(rep("ab", 32))]]],
                   [5, 0], [6, [[1, 101], [2, 4200], [3, 1200], [4, 300], [5, 86400]]],
                   [10, 1]])
    h .. frame(13, [[1, "2.8.1.abc1234"], [2, 23], [3, 1], [4, 1], [5, 1], [9, 43],
                    [10, 1], [11, 127]])
    # 8 channels: the primary with a 32-byte key, a secondary, 6 disabled
    h .. frame(10, [[1, 0], [2, [[2, bytes(rep("11", 32))], [3, "Primary"],
                                 [4, 1234567], [5, 1], [6, 1]]], [3, 1]])
    h .. frame(10, [[1, 1], [2, [[2, bytes(rep("22", 16))], [3, "Family"],
                                 [4, 7654321]]], [3, 2]])
    for i: 2 .. 7 h .. frame(10, [[1, i], [2, [[2, bytes()]]], [3, 0]]) end
    # config sections
    h .. frame(5, [[1, [[1, 2], [6, 4], [8, 1], [9, 3600], [12, "UTC0"]]]])        # device
    h .. frame(5, [[2, [[1, 900], [2, 1], [5, 30], [7, 811], [11, 3]]]])            # position
    h .. frame(5, [[3, [[1, 1], [7, 300], [8, 900], [9, 10]]]])                     # power
    h .. frame(5, [[4, [[1, 1], [3, "example-ssid"], [4, "pool.ntp.org"],
                        [9, "rsyslog.example"]]]])                                 # network
    h .. frame(5, [[5, [[1, 60], [3, 1], [6, 1]]]])                                 # display
    h .. frame(5, [[6, [[1, 1], [2, 0], [8, 3], [9, 1], [10, 30], [11, 1],
                        [13, 1], [104, 1]]]])                                       # lora
    h .. frame(5, [[7, [[1, 1], [2, 2], [3, 123456]]]])                             # bluetooth
    h .. frame(5, [[8, [[1, bytes(rep("ab", 32))], [2, bytes(rep("cd", 32))],
                        [3, bytes(rep("ef", 32))], [5, 1], [8, 1]]]])               # security
    h .. frame(5, [[9, []]])                                                        # sessionkey
    # module configs
    h .. frame(9, [[1, [[1, 1], [2, "mqtt.example.org"], [3, "user"], [4, "pass"],
                        [7, "msh/EU_868"], [8, 1]]]])                               # mqtt
    h .. frame(9, [[2, []]])                                                        # serial
    h .. frame(9, [[3, [[1, 1000]]]])                                               # ext notif
    h .. frame(9, [[4, [[1, 1], [6, 1]]]])                                          # s&f
    h .. frame(9, [[5, []]])                                                        # range test
    h .. frame(9, [[6, [[1, 1800], [2, 1800], [6, 1]]]])                            # telemetry
    h .. frame(9, [[7, [[1, 1]]]])                                                  # canned
    h .. frame(9, [[8, []]])                                                        # audio
    h .. frame(9, [[9, []]])                                                        # remote hw
    h .. frame(9, [[10, [[1, 1], [2, 14400]]]])                                     # neighbor
    h .. frame(9, [[11, [[2, 10], [3, 100]]]])                                      # ambient
    h .. frame(9, [[12, []]])                                                       # detection
    h .. frame(9, [[13, []]])                                                       # paxcounter
    # file list
    # the device UI settings, then the file list (2.6 and later send both)
    h .. frame(17, [[1, 1], [2, 30], [3, 1], [5, 2], [6, 1], [8, 0], [10, [[1, 1], [2, 1]]],
                    [12, bytes(rep("00", 24))]])
    for n: ["/prefs/config.proto", "/prefs/module.proto", "/prefs/channels.proto",
            "/prefs/db.proto", "/prefs/uiconfig.proto", "/prefs/cannedConf.proto",
            "/prefs/ringtone.proto", "/oem/oem.proto", "/static/index.html",
            "/static/assets/index.js.gz", "/static/assets/index.css.gz",
            "/static/favicon.ico", "/static/logo.svg", "/static/manifest.json",
            "/static/robots.txt", "/static/icon.png", "/static/apple-touch-icon.png",
            "/static/site.webmanifest"]
        h .. frame(15, [[1, n], [2, 1200]])
    end
    var done = bytes()
    wire.put_tag(done, 7, 0) wire.put_varint(done, WANT_NO_NODES)
    var f = bytes("94C3")
    f.add(size(done), -2)
    return h .. f .. done
end

# the busiest call of a fresh start that takes the handshake fed in `step`-byte USB
# packets with no pause, then a quiet gap
def run(step)
    harness.restart({"enabled": true, "allow1": "alice !11111111 " + rep("aa", 32)})
    harness.advance(1100)
    var main_us = harness.state()["call_us_max"]  # the main file (2 s at most)
    harness.reset_max()                            # callbacks from here
    harness.serial_attach()
    harness.advance(500)
    harness.serial_feed(bytes(), {"gap": true})     # the quiet marker: want_config goes
    harness.advance(10)
    harness.ok(size(harness.serial_written()) > 4, "want_config sent")
    var h = handshake()
    var at = 0
    while at < size(h)
        var n = size(h) - at
        if n > step n = step end
        # the line was quiet for idle_ms before the reply: its first packet has a gap
        harness.serial_feed(h[at .. at + n - 1], {"gap": at == 0})
        at += n
    end
    harness.serial_feed(bytes(), {"gap": true})
    harness.advance(3000)                       # decoded a few frames every 100 ms
    var why = ""
    for n: ["state", "desyncs", "sessions_lost", "node", "warnings"]
        why += " " + n + "=" + str(harness.value("meshtastic." + n))
    end
    harness.eq(harness.value("meshtastic.state"), "ready", str(step) + "-byte packets:" + why)
    harness.eq(harness.value("meshtastic.node_fw"), "2.8.1.abc1234")
        harness.eq(harness.value("meshtastic.desyncs"), "0")
    var st = harness.state()
    # below the cap with room: at the cap the engine's emergency collection leaks
    harness.ok(st["psram_peak"] < st["psram_cap"] * 9 / 10,
               "memory peak " + str(st["psram_peak"]) + " of " + str(st["psram_cap"]))
    return [size(h), st["call_us_max_since"], st["cpu_permille"], main_us]
end

# the small packets first, in case the busiest-call figure is kept across restarts
var usb = run(64)
var whole = run(4096)
harness.ok(whole[0] > 1600 && whole[0] < 1900, "a 1.7 KB handshake: " + str(whole[0]))
# cpu normal: 200 ms a call and 20 % of 10 s. The harness's prices can read half the
# device's time for this kind of work (harness/device_costs.txt), so half of each is the bar
print("mesh-busiest: 1 KB packets " + str(whole[1]) + " us, 64-byte packets " + str(usb[1]) +
      " us, cpu " + str(whole[2]) + " per mille, main file " + str(whole[3]) + " us")
harness.ok(whole[1] < 100000, "1 KB in one call: " + str(whole[1]) + " us")
harness.ok(usb[1] < 100000, "64-byte packets: " + str(usb[1]) + " us")
harness.ok(whole[2] < 100, "cpu " + str(whole[2]) + " per mille of the 10 s window")
harness.ok(whole[3] < 1000000, "the main file: " + str(whole[3]) + " us of its 2 s")
