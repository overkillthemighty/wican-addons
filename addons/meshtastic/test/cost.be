# A profile, not a check: the work of each handshake frame in its own call, printed as
# "mesh-cost" lines (run the suite with -v). Built on handshake.be's frames.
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


harness.restart({"enabled": true, "allow1": "alice !11111111 " + rep("aa", 32)})
harness.advance(1100)
harness.serial_attach()
harness.advance(500)
harness.serial_feed(bytes(), {"gap": true})
harness.advance(10)
var h = handshake()
var keys = ["allocs", "alloc_bytes", "gcs", "gc_kept", "gc_freed", "calls"]
def step(what, f)
    var a = harness.state()
    harness.reset_max()
    f()
    var b = harness.state()
    var o = "mesh-cost " + what + ": max_us=" + str(b["call_us_max_since"])
    for k: keys o += " " + k + "=" + str(b[k] - a[k]) end
    print(o)
end
# frame by frame, each in its own call: [variant field, body bytes]
var at = 0
var first = true
while at < size(h)
    var n = (h[at + 2] << 8) | h[at + 3]
    var fr = h[at .. at + 3 + n]
    var fl = wire.fields(fr, 4, n)
    var variant = size(fl) > 1 ? fl[1][0] : -1
    var sub = -1
    if size(fl) > 1 && fl[1][1] == 2
        var inner = wire.fields(fr, fl[1][2][0], fl[1][2][1])
        if inner != nil && size(inner) > 0 sub = inner[0][0] end
    end
    step("frame v" + str(variant) + "." + str(sub) + " " + str(n) + "B", def ()
        harness.serial_feed(fr, {"gap": first}) harness.advance(5) end)
    first = false
    at += 4 + n
end
step("gap", def () harness.serial_feed(bytes(), {"gap": true}) harness.advance(5) end)
print("mesh-cost state=" + str(harness.value("meshtastic.state")))
