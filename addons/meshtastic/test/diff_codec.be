# meshtastic: proto.be, stream.be, report.be and nodecfg.be against the C mesh_link on random
# and mutated input. Runs only when the harness has the C oracle.

if !harness.has_oracle()
    return                              # a harness built without the C mesh_link
end

var ml_stream = harness.source("stream.be")
var ml_proto = harness.source("proto.be")
var ml_nodecfg = harness.source("nodecfg.be")
var ml_report = harness.source("report.be")

var U32 = 0xFFFFFFFF
def rep(s, n) var r = "" for i: 1 .. n r += s end return r end

var s_r = 1
def rnd(n)
    var x = s_r
    x ^= (x << 13) & U32
    x ^= x >> 17
    x ^= (x << 5) & U32
    s_r = x
    return x % n
end
def pick(l) return l[rnd(size(l))] end
# the first n bytes (b[0 .. -1] would be all of them)
def head(b, n) return (n <= 0) ? bytes() : b[0 .. n - 1] end
def tail(b, at) return (at >= size(b)) ? bytes() : b[at .. size(b) - 1] end
def rbytes(n) var b = bytes() for i: 1 .. n b.add(rnd(256), 1) end return b end

def diff(a, b)
    if isinstance(a, map) && isinstance(b, map)
        if size(a) != size(b) return ": " + str(a.keys()) + " vs " + str(b.keys()) end
        for k: a.keys()
            if !b.contains(k) return "." + str(k) + " missing in C" end
            var d = diff(a[k], b[k])
            if d != nil return "." + str(k) + d end
        end
        return nil
    end
    if isinstance(a, list) && isinstance(b, list)
        if size(a) != size(b) return ": " + str(size(a)) + " items vs " + str(size(b)) end
        var i = 0
        while i < size(a)
            var d = diff(a[i], b[i])
            if d != nil return "[" + str(i) + "]" + d end
            i += 1
        end
        return nil
    end
    if a == b return nil end
    return ": Berry " + str(a) + ", C " + str(b)
end
def same(a, b, where)
    var d = diff(a, b)
    if d != nil harness.fail(where + d) end
end

# ---- a protobuf writer with random wire-level variations ---------------------
# fields: [field, value]; int = varint (sometimes fixed32), string/bytes = LEN, list =
# nested message
def msg(fields)
    var b = bytes()
    for f: fields
        var v = f[1]
        if isinstance(v, list) v = msg(v) end
        if type(v) == "string" v = bytes().fromstring(v) end
        if isinstance(v, bytes)
            wire.put_tag(b, f[0], 2) wire.put_varint(b, size(v)) b .. v
        elif size(f) > 2 && f[2] == 5
            wire.put_tag(b, f[0], 5) wire.put_fixed32(b, v & U32)
        else
            wire.put_tag(b, f[0], 0) wire.put_varint(b, v)
        end
    end
    return b
end

def u32() return pick([0, 1, 0x7F, 0x80, 0x3FFF, 0x4000, 0x11111111, U32, rnd(1 << 30)]) end

def data_msg()
    var d = [[1, pick([1, 1, 1, 5, 67, 0, 256, 300])], [2, rbytes(rnd(40))]]
    if rnd(3) == 0 d.push([6, u32(), 5]) end                 # request_id
    if rnd(4) == 0 d.push([3, 1]) end
    return d
end

def packet_msg()
    var p = []
    if rnd(10) p.push([1, u32(), rnd(4) ? 5 : 0]) end        # from, fixed32 or varint
    if rnd(10) p.push([2, u32(), rnd(4) ? 5 : 0]) end
    if rnd(3) == 0 p.push([3, rnd(8)]) end
    if rnd(5) p.push([4, data_msg()]) else p.push([5, rbytes(rnd(30))]) end
    if rnd(10) p.push([6, u32(), 5]) end
    if rnd(2) p.push([7, u32(), 5]) end
    if rnd(2) p.push([8, rnd(1 << 30), 5]) end                 # rx_snr (a float's bits)
    if rnd(2) p.push([9, rnd(8)]) end
    if rnd(3) == 0 p.push([10, rnd(2)]) end
    if rnd(3) == 0 p.push([12, rnd(200)]) end
    if rnd(2) p.push([15, rnd(8)]) end
    if rnd(3) == 0 p.push([16, rbytes(pick([32, 32, 32, 0, 16, 33]))]) end
    if rnd(3) == 0 p.push([17, rnd(2)]) end
    if rnd(4) == 0 p.push([21, rnd(6)]) end
    if rnd(6) == 0 p.push([pick([11, 13, 14, 18, 19, 20, 99]), rnd(1000)]) end
    # shuffle a little: fields may come in any order
    if size(p) > 1 && rnd(3) == 0
        var i = rnd(size(p)) var j = rnd(size(p))
        var t = p[i] p[i] = p[j] p[j] = t
    end
    return p
end

def fromradio()
    var k = rnd(12)
    var top = [[1, rnd(100000)]]
    if k < 5 top.push([2, packet_msg()])
    elif k == 5 top.push([3, [[1, u32(), rnd(3) ? 0 : 5], [8, rnd(100)]]])
    elif k == 6 top.push([7, u32()])
    elif k == 7 top.push([8, rnd(2)])
    elif k == 8 top.push([11, [[1, rnd(20)], [2, rnd(20)]]])
    elif k == 9 top.push([pick([4, 5, 9, 10, 13, 15, 17]), rbytes(rnd(30))])
    elif k == 10 top.push([2, packet_msg()]) top.push([7, u32()])     # two variants
    else top = [[pick([1, 2, 3, 7, 8]), rbytes(rnd(10))]]             # a wrong wire type
    end
    return msg(top)
end

def mutate(b)
    b = b.copy()
    var k = rnd(6)
    if size(b) == 0 return rbytes(rnd(8)) end
    if k == 0 b[rnd(size(b))] = rnd(256)
    elif k == 1 b = head(b, rnd(size(b)))                             # cut short
    elif k == 2 b = b .. rbytes(rnd(6) + 1)
    elif k == 3
        var at = rnd(size(b))
        b = head(b, at) .. rbytes(rnd(4) + 1) .. tail(b, at)
    elif k == 4 b[rnd(size(b))] = b[rnd(size(b))] ^ (1 << rnd(8))
    else b = rbytes(rnd(48))
    end
    return b
end

# ---- the decoder ----------------------------------------------------------------
def test_decode()
    s_r = 11
    var kinds = {}
    var refused = 0
    for n: 1 .. 6000
        var b = fromradio()
        if rnd(3) == 0 b = mutate(b) end
        var mine = ml_proto.decode(b)
        var c = harness.ml_pb_decode(b)
        var where = "decode " + str(n) + " " + b.tohex()
        if mine == nil || c == nil
            harness.eq(mine == nil, c == nil, where + ": refused by one side only")
            refused += 1
            continue
        end
        harness.eq(mine["kind"], c["kind"], where + " kind")
        harness.eq(mine["value"], c["value"], where + " value")
        if c["kind"] == "packet" same(mine["pkt"], c["pkt"], where + " pkt") end
        kinds[c["kind"]] = kinds.find(c["kind"], 0) + 1
    end
    for k: ["packet", "my_info", "config_complete", "rebooted", "other"]
        harness.ok(kinds.find(k, 0) > 50, "decode: too few " + k)
    end
    harness.ok(refused > 300, "decode: too few malformed bodies")
end

# ---- the stream -----------------------------------------------------------------
def framed(body)
    var f = bytes("94C3")
    f.add(size(body), -2)
    return f .. body
end

def chunk()
    var k = rnd(10)
    if k < 5 return framed(fromradio()) end
    if k == 5 return bytes().fromstring(pick(["INFO  | ok\r\n", "x", "DEBUG | ", "\x94"]))
    end
    if k == 6 return bytes("94C3") .. bytes(pick(["02", "0201", "FFFF", "0000", "01"]))
    end                                                                 # odd lengths
    if k == 7 var f = framed(fromradio()) return head(f, rnd(size(f))) end
    if k == 8 return framed(rbytes(rnd(600))) end                      # maybe over 512
    return rbytes(rnd(20))
end

def stream_map(s)
    var r = s.r
    return {"state": r.state, "want": r.want, "got": r.got, "loose": r.loose,
            "bad_len": r.bad_len, "synced": s.synced, "epoch": s.epoch,
            "desyncs": s.desyncs, "discarded": s.discarded}
end

def test_stream()
    var frames = 0
    for seed: 1 .. 12
        s_r = 100 + seed
        var s = ml_stream.state()
        var h = harness.ml_stream_new()
        for n: 1 .. 250
            var where = "stream seed " + str(seed) + " step " + str(n)
            var k = rnd(12)
            if k == 0 || k == 3                      # quiet lines resync often
                ml_stream.gap(s) harness.ml_stream_gap(h)
            elif k == 1
                ml_stream.lost(s) harness.ml_stream_lost(h)
            elif k == 2
                var e = s.epoch - rnd(2)
                harness.eq(ml_stream.confirm(s, e), harness.ml_stream_confirm(h, e),
                           where + " confirm")
            else
                var d = chunk()
                var mine = ml_stream.feed(s, d)
                same(mine, harness.ml_stream_feed(h, d), where + " frames")
                frames += size(mine)
            end
            same(stream_map(s), harness.ml_stream_state(h), where + " state")
        end
        harness.ml_stream_free(h)
    end
    harness.ok(frames > 300, "stream: too few frames came out: " + str(frames))
end

# ---- the report -----------------------------------------------------------------
var NAMES = ["SOC", "FUEL", "HV_V", "RANGE", "SW_SOC", "ODO", "TEMP_OUT", "x", "A_B",
             "veryveryverylongname_over", "Lock", "soc", "BAT_12V", "1ABC", "a.b"]
var RES = ["0.1", "1", "0.5", "0.01", "10", "1e-3", "1E2", "0.001", "100", "0", "-1",
           "abc", "", "0x10", ".5", "5.", "1e40", "2.5e-1", " 0.1", "0.1 ", "nan", "inf",
           "0.0000001", "3"]

def spec()
    var k = rnd(30)
    if k == 0 return "" end
    if k == 1 return pick([",", "SOC", "/0.1", "SOC/", "SOC/0.1,", ",SOC/0.1", "SOC//1",
                           "SOC/0.1/2", " SOC/0.1", "SOC /0.1"]) end
    var n = rnd(6) + 1
    if rnd(10) == 0 n = rnd(40) + 1 end
    var s = ""
    for i: 1 .. n
        if i > 1 s += pick([",", ",", ",", ", ", " ,"]) end
        s += pick(NAMES) + pick(["/", "/", "/", ":", ""]) + pick(RES)
        if rnd(8) == 0 s += pick([":2", ":4", ":3", ""]) end
    end
    return s
end

def value()
    var k = rnd(10)
    if k == 0 return nil end
    if k == 1 return [rnd(100000) - 50000, rnd(4) ? 0 : rnd(100000)] end
    if k == 2 return [pick([1e9, -1e9, 3e38, 1e300, -0.0, 0.05, 0.15, 0.25, 2.5]), 0] end
    if k == 3 return [pick([32767, 32768, -32768, -32769, 2147483647, 2147483648]) * 0.1, 0]
    end
    return [(rnd(2000000) - 1000000) / 1000.0, rnd(3) ? 0 : pick([1, 60, 3600, U32])]
end

def test_report()
    s_r = 7
    var ok = 0
    var built = 0
    for n: 1 .. 2500
        var sp = spec()
        var where = "report " + str(n) + " '" + sp + "'"
        var mine = ml_report.ml_rep_parse(sp, 200)
        var c = harness.ml_rep_parse(sp, 200)
        harness.eq(mine["ok"], c["ok"], where + " ok")
        harness.eq(mine["err"], c["err"], where + " err")
        if !c["ok"] continue end
        ok += 1
        harness.eq(mine["d"]["n"], c["n"], where + " n")
        harness.eq(mine["d"]["hash"], c["hash"], where + " hash")
        # names and sizes exactly; a resolution outside report.be's exact path (over 18
        # digits, or an exponent past 22) comes from Berry's real(), which can be a bit
        # off strtod: within 1e-15 of it, and the frames below must still be equal
        harness.eq(size(mine["d"]["f"]), size(c["fields"]), where + " fields")
        for i: 0 .. size(c["fields"]) - 1
            var a = mine["d"]["f"][i]
            var e = c["fields"][i]
            harness.eq(a["name"], e["name"], where + " name")
            harness.eq(a["size"], e["size"], where + " size")
            var dr = a["res"] - e["res"]
            if dr < 0 dr = -dr end
            harness.ok(a["res"] == e["res"] || dr <= e["res"] * 1e-15,
                       where + " res " + str(a["res"]))
        end

        var vals = {}
        for f: c["fields"]
            var v = value()
            if v != nil vals[f["name"]] = v end
        end
        var seq = rnd(65536)
        var epoch = rnd(2) ? 1796871730 + rnd(100000) : 0
        var flags = rnd(4)
        var b = ml_report.ml_rep_build(mine["d"], seq, epoch, flags,
                                       def (name) return vals.find(name) end, 512)
        var cb = harness.ml_rep_build(sp, seq, epoch, flags, vals)
        if cb == nil
            harness.eq(size(b), 0, where + " built by Berry only")
        else
            harness.eq(b, cb, where + " frame " + str(vals))
            built += 1
        end
    end
    harness.ok(ok > 300 && built > 300, "report: " + str(ok) + " parsed, " + str(built) +
               " built")
end

# ---- the node's configuration ---------------------------------------------------
def cfg_frame()
    var k = rnd(9)
    var v
    if k == 0 v = [5, [[1, [[1, rnd(13)], [6, rnd(7)], [2, rnd(2)]]]]]         # device
    elif k == 1 v = [5, [[3, [[1, rnd(2)], [7, rnd(1000)]]]]]                  # power
    elif k == 2 v = [5, [[4, [[1, rnd(2)], [3, "ssid"]]]]]                     # network
    elif k == 3 v = [5, [[7, [[1, rnd(2)], [2, rnd(4)], [3, rnd(999999)]]]]]   # bluetooth
    elif k == 4
        var sec = [[1, rbytes(32)]]
        for i: 1 .. rnd(5) sec.push([3, rbytes(pick([32, 32, 0, 5]))]) end
        if rnd(2) sec.push([pick([4, 5, 6, 8]), rnd(2)]) end
        v = [5, [[8, sec]]]                                                     # security
    elif k == 5 v = [9, [[1, [[1, rnd(2)], [2, "mqtt.example.org"]]]]]          # mqtt
    elif k == 6 v = [9, [[4, [[1, rnd(2)], [6, rnd(2)]]]]]                      # s&f
    elif k == 7
        v = [13, [[1, pick(["2.8.1.abc1234", "", rep("9", 30), "2.7\x01x", "2.6.11"])],
                  [3, rnd(2)], [5, rnd(2)]]]                                    # metadata
    else v = [pick([2, 3, 7, 10, 15]), rbytes(rnd(12))]
    end
    var b = msg([[1, rnd(1000)], v])
    if rnd(4) == 0 b = mutate(b) end
    return b
end

def nodecfg_map(c)
    var m = c.to_map()
    var w = ml_nodecfg.warnings(c)
    m["warnings"] = w
    m["list"] = ml_nodecfg.list(w, 160)["text"]
    return m
end

def test_nodecfg()
    var fed = 0
    for seed: 1 .. 10
        s_r = 300 + seed
        var c = ml_nodecfg.state()
        var h = harness.ml_nodecfg_new()
        for n: 1 .. 200
            var b = cfg_frame()
            var where = "nodecfg seed " + str(seed) + " step " + str(n) + " " + b.tohex()
            var r = ml_nodecfg.feed(c, b)
            harness.eq(r, harness.ml_nodecfg_feed(h, b), where + " feed")
            if r fed += 1 end
            same(nodecfg_map(c), harness.ml_nodecfg_state(h), where + " state")
        end
        harness.ml_nodecfg_free(h)
    end
    harness.ok(fed > 500, "nodecfg: too few frames taken: " + str(fed))
end

test_decode()
test_stream()
test_report()
test_nodecfg()
