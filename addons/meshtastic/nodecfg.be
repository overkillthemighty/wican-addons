# What the radio's own configuration says, and which settings are a problem for a command link.
# Ported from mesh_link_nodecfg.c / .h (volt-build meatpi-components 948d020), 2026-12-27,
# with the pure text of ml_node_ready() from mesh_link_node.c (ready_line).
#
# The want_config handshake sends the node's Config and ModuleConfig, one variant per section,
# and its DeviceMetadata. feed() reads those out of FromRadio frames: config (5), module config
# (9), metadata (13); everything else, in or out of them, is skipped by tag. proto3 leaves a
# false / 0 field out, so a section that was never received is never warned about (the `seen`
# mask), while an absent field inside a received section is false / 0.
#
# Field numbers: FromRadio config 5, moduleConfig 9, metadata 13; Config device 1 {role 1,
# rebroadcast_mode 6}, power 3 {is_power_saving 1}, network 4 {wifi_enabled 1}, bluetooth 7
# {enabled 1, mode 2}, security 8 {admin_key 3 (repeated), admin_channel_enabled 8}; ModuleConfig
# mqtt 1 {enabled 1}, store_forward 4 {enabled 1, is_server 6}; DeviceMetadata.firmware_version 1.
#
# A ml_nodecfg_t is an instance of this class (ml_nodecfg.state() or ml_nodecfg()) with the C
# field names. The functions take it as `c`, as the C does: ml_nodecfg.feed(c, body).
# list() returns {"count": n, "text": s} instead of the C's return value and buffer.

class ml_nodecfg
    static ML_NC_FW_MAX = 24
    static ML_NC_DEVICE = 0x01
    static ML_NC_POWER = 0x02
    static ML_NC_NETWORK = 0x04
    static ML_NC_BLUETOOTH = 0x08
    static ML_NC_SECURITY = 0x10
    static ML_NC_MQTT = 0x20
    static ML_NC_SF = 0x40
    static ML_NC_META = 0x80
    static ML_ROLE_CLIENT_MUTE = 1
    static ML_REBROADCAST_NONE = 4
    static ML_BT_NO_PIN = 2
    static ML_NW_BLUETOOTH_ON = 0x001
    static ML_NW_BLUETOOTH_NOPIN = 0x002
    static ML_NW_SF_SERVER = 0x004
    static ML_NW_ADMIN_CHANNEL = 0x008
    static ML_NW_MQTT_ON = 0x010
    static ML_NW_WIFI_ON = 0x020
    static ML_NW_POWER_SAVING = 0x040
    static ML_NW_NO_REBROADCAST = 0x080
    static ML_NW_COUNT = 8
    static WORDS = ["bluetooth_on", "bluetooth_no_pin", "store_forward_server", "admin_channel",
                    "mqtt_on", "wifi_on", "power_saving", "no_rebroadcast"]

    # the state (ml_nodecfg_t); ml_nodecfg_init() is init() / reset()
    var fw, seen, role, rebroadcast_mode, bt_mode, n_admin_keys
    var is_power_saving, wifi_enabled, bt_enabled, admin_channel_enabled
    var mqtt_enabled, sf_enabled, sf_server

    def init()
        self.reset()
    end

    def reset()
        self.fw = ""
        self.seen = 0
        self.role = 0
        self.rebroadcast_mode = 0
        self.bt_mode = 0
        self.n_admin_keys = 0
        self.is_power_saving = false
        self.wifi_enabled = false
        self.bt_enabled = false
        self.admin_channel_enabled = false
        self.mqtt_enabled = false
        self.sf_enabled = false
        self.sf_server = false
    end

    def assign(o)
        self.fw = o.fw
        self.seen = o.seen
        self.role = o.role
        self.rebroadcast_mode = o.rebroadcast_mode
        self.bt_mode = o.bt_mode
        self.n_admin_keys = o.n_admin_keys
        self.is_power_saving = o.is_power_saving
        self.wifi_enabled = o.wifi_enabled
        self.bt_enabled = o.bt_enabled
        self.admin_channel_enabled = o.admin_channel_enabled
        self.mqtt_enabled = o.mqtt_enabled
        self.sf_enabled = o.sf_enabled
        self.sf_server = o.sf_server
    end

    def copy()
        var o = ml_nodecfg()
        o.assign(self)
        return o
    end

    def to_map()
        return {"fw": self.fw, "seen": self.seen, "role": self.role,
                "rebroadcast_mode": self.rebroadcast_mode, "bt_mode": self.bt_mode,
                "n_admin_keys": self.n_admin_keys, "is_power_saving": self.is_power_saving,
                "wifi_enabled": self.wifi_enabled, "bt_enabled": self.bt_enabled,
                "admin_channel_enabled": self.admin_channel_enabled,
                "mqtt_enabled": self.mqtt_enabled, "sf_enabled": self.sf_enabled,
                "sf_server": self.sf_server}
    end

    static def state()
        return ml_nodecfg()
    end

    static def ml_nodecfg_init(c)
        c.reset()
    end

    # The fields of the message in b[off, end), as the C's reader would take them in order:
    # [[field, wt, value], ...] and ok. value is the int of a varint, [off, len] of a
    # length-delimited field, nil for fixed32 / fixed64 (never read here). The list holds what
    # was read before a malformed field (a cut varint or length, field 0, wire type 3, 4, 6, 7),
    # then ok is false. Every field takes at least one byte: the loop is bounded by the size.
    static def _scan(b, off, stop)
        var out = []
        while off < stop
            var t = wire.varint(b, off)
            if t == nil || t[1] > stop
                return [out, false]
            end
            var field = (t[0] >> 3) & 0xFFFFFFFF
            var wt = t[0] & 7
            off = t[1]
            if field == 0
                return [out, false]
            end
            if wt == 0
                var v = wire.varint(b, off)
                if v == nil || v[1] > stop
                    return [out, false]
                end
                out.push([field, 0, v[0]])
                off = v[1]
            elif wt == 2
                var l = wire.varint(b, off)
                if l == nil || l[1] > stop || l[0] < 0 || l[0] > stop - l[1]
                    return [out, false]
                end
                out.push([field, 2, [l[1], l[0]]])
                off = l[1] + l[0]
            elif wt == 1 || wt == 5
                var n = (wt == 1) ? 8 : 4
                if stop - off < n
                    return [out, false]
                end
                out.push([field, wt, nil])
                off += n
            else
                return [out, false]
            end
        end
        return [out, true]
    end

    # a uint64 clamped to a byte (a varint past 2^63 reads as negative here)
    static def _clamp8(v)
        return (v < 0 || v > 255) ? 255 : v
    end

    # a section of up to two varint fields: fa -> a, fb -> b (fb 0: none). Last one wins; an
    # absent one is 0. Returns [a, b].
    static def _two(fields, fa, fb)
        var a = 0
        var b = 0
        for f: fields
            if f[1] == 0
                if f[0] == fa
                    a = f[2]
                elif fb != 0 && f[0] == fb
                    b = f[2]
                end
            end
        end
        return [a, b]
    end

    static def _walk_security(b, sub, c)
        var s = ml_nodecfg._scan(b, sub[0], sub[0] + sub[1])
        c.n_admin_keys = 0
        c.admin_channel_enabled = false
        for f: s[0]
            if f[0] == 3 && f[1] == 2
                if c.n_admin_keys < 255
                    c.n_admin_keys += 1
                end
            elif f[0] == 8 && f[1] == 0
                c.admin_channel_enabled = (f[2] != 0)
            end
        end
        return s[1]
    end

    # Config { oneof payload_variant }: the section it holds
    static def _walk_config(b, off, len, c)
        var top = ml_nodecfg._scan(b, off, off + len)
        for f: top[0]
            if f[1] != 2 || !(f[0] == 1 || f[0] == 3 || f[0] == 4 || f[0] == 7 || f[0] == 8)
                continue
            end
            var sub = f[2]
            var ok = true
            if f[0] == 8
                ok = ml_nodecfg._walk_security(b, sub, c)
                c.seen |= ml_nodecfg.ML_NC_SECURITY
            else
                var s = ml_nodecfg._scan(b, sub[0], sub[0] + sub[1])
                ok = s[1]
                if f[0] == 1
                    var ab = ml_nodecfg._two(s[0], 1, 6)
                    c.role = ml_nodecfg._clamp8(ab[0])
                    c.rebroadcast_mode = ml_nodecfg._clamp8(ab[1])
                    c.seen |= ml_nodecfg.ML_NC_DEVICE
                elif f[0] == 3
                    c.is_power_saving = (ml_nodecfg._two(s[0], 1, 0)[0] != 0)
                    c.seen |= ml_nodecfg.ML_NC_POWER
                elif f[0] == 4
                    c.wifi_enabled = (ml_nodecfg._two(s[0], 1, 0)[0] != 0)
                    c.seen |= ml_nodecfg.ML_NC_NETWORK
                else
                    var ab = ml_nodecfg._two(s[0], 1, 2)
                    c.bt_enabled = (ab[0] != 0)
                    c.bt_mode = ml_nodecfg._clamp8(ab[1])
                    c.seen |= ml_nodecfg.ML_NC_BLUETOOTH
                end
            end
            if !ok
                return false
            end
        end
        return top[1]
    end

    # ModuleConfig { oneof }: mqtt (1), store_forward (4)
    static def _walk_module(b, off, len, c)
        var top = ml_nodecfg._scan(b, off, off + len)
        for f: top[0]
            if f[1] != 2 || !(f[0] == 1 || f[0] == 4)
                continue
            end
            var sub = f[2]
            var s = ml_nodecfg._scan(b, sub[0], sub[0] + sub[1])
            if f[0] == 1
                c.mqtt_enabled = (ml_nodecfg._two(s[0], 1, 0)[0] != 0)
                c.seen |= ml_nodecfg.ML_NC_MQTT
            else
                var ab = ml_nodecfg._two(s[0], 1, 6)
                c.sf_enabled = (ab[0] != 0)
                c.sf_server = (ab[1] != 0)
                c.seen |= ml_nodecfg.ML_NC_SF
            end
            if !s[1]
                return false
            end
        end
        return top[1]
    end

    # DeviceMetadata: firmware_version (1), printable ASCII only, 24 characters at most
    static def _walk_meta(b, off, len, c)
        var top = ml_nodecfg._scan(b, off, off + len)
        for f: top[0]
            if f[0] != 1 || f[1] != 2
                continue
            end
            var n = f[2][1]
            if n > ml_nodecfg.ML_NC_FW_MAX  n = ml_nodecfg.ML_NC_FW_MAX  end
            var s = bytes()
            for k: 0 .. n - 1
                var ch = b[f[2][0] + k]
                s.add((ch >= 0x20 && ch < 0x7F) ? ch : 63, 1)     # '?': it goes into JSON
            end
            c.fw = s.asstring()
            c.seen |= ml_nodecfg.ML_NC_META
        end
        return top[1]
    end

    # Merge one FromRadio frame body (bytes) into c. A variant is committed only when it
    # parsed completely. false = a malformed frame (nothing from the bad variant is kept; the
    # variants before it are); a frame with no config in it is true, unchanged. nil = empty.
    static def feed(c, body)
        var b = (body == nil) ? bytes() : body
        var work = c.copy()                       # committed per whole variant
        var top = ml_nodecfg._scan(b, 0, size(b))
        for f: top[0]
            if f[1] != 2 || !(f[0] == 5 || f[0] == 9 || f[0] == 13)
                continue                          # packet, my_info, the rest
            end
            var ok = true
            if f[0] == 5
                ok = ml_nodecfg._walk_config(b, f[2][0], f[2][1], work)
            elif f[0] == 9
                ok = ml_nodecfg._walk_module(b, f[2][0], f[2][1], work)
            else
                ok = ml_nodecfg._walk_meta(b, f[2][0], f[2][1], work)
            end
            if !ok
                return false
            end
            c.assign(work)
        end
        return top[1]
    end

    static def ml_nodecfg_feed(c, body)
        return ml_nodecfg.feed(c, body)
    end

    # the warning bits, in the order of word()
    static def warnings(c)
        var m = 0
        var bt = (c.seen & ml_nodecfg.ML_NC_BLUETOOTH) != 0 && c.bt_enabled
        var quiet = c.role == ml_nodecfg.ML_ROLE_CLIENT_MUTE
                    || c.rebroadcast_mode == ml_nodecfg.ML_REBROADCAST_NONE
        if bt
            m |= ml_nodecfg.ML_NW_BLUETOOTH_ON
        end
        if bt && c.bt_mode == ml_nodecfg.ML_BT_NO_PIN
            m |= ml_nodecfg.ML_NW_BLUETOOTH_NOPIN
        end
        if (c.seen & ml_nodecfg.ML_NC_SF) != 0 && c.sf_enabled && c.sf_server
            m |= ml_nodecfg.ML_NW_SF_SERVER
        end
        if (c.seen & ml_nodecfg.ML_NC_SECURITY) != 0 && c.admin_channel_enabled
            m |= ml_nodecfg.ML_NW_ADMIN_CHANNEL
        end
        if (c.seen & ml_nodecfg.ML_NC_MQTT) != 0 && c.mqtt_enabled
            m |= ml_nodecfg.ML_NW_MQTT_ON
        end
        if (c.seen & ml_nodecfg.ML_NC_NETWORK) != 0 && c.wifi_enabled
            m |= ml_nodecfg.ML_NW_WIFI_ON
        end
        if (c.seen & ml_nodecfg.ML_NC_POWER) != 0 && c.is_power_saving
            m |= ml_nodecfg.ML_NW_POWER_SAVING
        end
        if (c.seen & ml_nodecfg.ML_NC_DEVICE) != 0 && quiet
            m |= ml_nodecfg.ML_NW_NO_REBROADCAST
        end
        return m
    end

    static def ml_nodecfg_warnings(c)
        return ml_nodecfg.warnings(c)
    end

    # the word of warning bit n (0..7), nil beyond
    static def word(n)
        return (n >= 0 && n < ml_nodecfg.ML_NW_COUNT) ? ml_nodecfg.WORDS[n] : nil
    end

    static def ml_nodecfg_word(n)
        return ml_nodecfg.word(n)
    end

    # The words of mask, comma-separated, as {"count": how many words the mask holds, "text"}.
    # cap is the C's buffer size (nil: no limit): a word that does not fit whole, with its
    # comma and a terminator, ends the text there. cap 0 gives count 0 and "".
    static def list(mask, cap)
        var count = 0
        var text = ""
        var full = false
        if cap != nil && cap == 0
            return {"count": 0, "text": ""}
        end
        for i: 0 .. ml_nodecfg.ML_NW_COUNT - 1
            if (mask & (1 << i)) == 0
                continue
            end
            count += 1
            if full
                continue
            end
            var piece = (size(text) > 0 ? "," : "") + ml_nodecfg.WORDS[i]
            if cap == nil || size(piece) < cap - size(text)
                text += piece
            else
                full = true                      # does not fit whole: stop here
            end
        end
        return {"count": count, "text": text}
    end

    static def ml_nodecfg_list(mask, cap)
        return ml_nodecfg.list(mask, cap)
    end

    # The log line of ml_node_ready() (mesh_link_node.c): "node firmware 2.8.1.abc1234, 2
    # configuration warnings: bluetooth_on,wifi_on". The firmware is "?" when never received.
    static def ready_line(c)
        var l = ml_nodecfg.list(ml_nodecfg.warnings(c), 160)
        var n = l["count"]
        return "node firmware " + (size(c.fw) > 0 ? c.fw : "?") + ", " + str(n) +
               " configuration warning" + (n == 1 ? "" : "s") + (n > 0 ? ": " : "") + l["text"]
    end
end

return ml_nodecfg
