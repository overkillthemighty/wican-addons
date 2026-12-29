# The telemetry frame codec: a `NAME/res[/4]` dictionary, its hash, and the binary report.
# Ported from mesh_link_report.c / .h (volt-build meatpi-components 948d020), 2026-12-27.
#
# Frame, little-endian: 'W' 1 | dictionary hash (2) | sequence (2) | epoch (4) | flags (1) |
# entries: id (1) + age (1, minutes, 254 = 254+, 255 = unknown) + value (int16, or int32 for a
# /4 field) = round(value / res), halves away from zero. A value with no reading is left out.
#
# A dictionary (ml_rep_dict_t) is a map: {"f": [{"name", "res", "size"}, ...], "n", "hash"}.
# parse() and port_refused() return maps instead of the C's bool + out-parameter:
#   parse(...)         -> {"ok": bool, "d": dictionary, "err": text}   (err is "" when ok)
#   port_refused(port) -> {"refused": bool, "err": text}
# The value getter of build() is a function get(name) -> [value, age_s] or nil (no reading).
# An age that is nil, negative or 0xFFFFFFFF or more is "unknown" (the C's UINT32_MAX).

class ml_report
    static ML_REP_MAX_FIELDS = 40
    static ML_REP_NAME_MAX = 32
    static ML_REP_HDR = 11
    static ML_REP_MAGIC = 0x57
    static ML_REP_VERSION = 1
    static ML_PORT_PRIVATE = 256
    # the C's parse buffer: 40 * (32 + 12), minus the terminator
    static SPEC_MAX = 1759

    # CRC-16/CCITT-FALSE of bytes or a text. crc() takes 4 KB a call: chain longer data.
    static def ml_rep_crc16(data)
        var n = size(data)
        if n <= 4096
            return crc("ccitt16", data)
        end
        var b = (type(data) == "string") ? bytes().fromstring(data) : data
        var c = 0xFFFF
        var at = 0
        while at < n
            var e = at + 4096
            if e > n  e = n  end
            c = crc("ccitt16", b[at .. e - 1], c)
            at = e
        end
        return c
    end

    # Berry raises on a real division by zero, so build the specials by overflow
    static def _inf()
        var x = 1e308
        return x * 10.0
    end

    static def _nan()
        var x = ml_report._inf()
        return x - x
    end

    static def _is_space(c)
        return c == 32 || (c >= 9 && c <= 13)
    end

    static def _hexval(c)
        if c >= 48 && c <= 57  return c - 48  end
        if c >= 97 && c <= 102  return c - 87  end
        if c >= 65 && c <= 70  return c - 55  end
        return -1
    end

    # 10^k as an exact double (k 0..22)
    static def _p10(k)
        var p = 1.0
        for i: 1 .. k
            p *= 10.0
        end
        return p
    end

    # C strtod() on the bytes sb from `at`: [value, end_index], or nil when no number starts
    # there (the C's end == start). Decimal, inf/infinity, nan and hex floats, as glibc reads
    # them in the C locale. A decimal that the exact fast path (mantissa < 2^53, |exp10| <= 22)
    # cannot do goes through real().
    static def _strtod(sb, at)
        var n = size(sb)
        var i = at
        while i < n && ml_report._is_space(sb[i])  i += 1  end
        var neg = false
        if i < n && (sb[i] == 43 || sb[i] == 45)
            neg = (sb[i] == 45)
            i += 1
        end
        var rest = n - i
        # inf / infinity / nan, any case
        if rest >= 3
            var w = sb[i .. i + 2].asstring()
            w = ml_report._lower(w)
            if w == "inf"
                var e = i + 3
                if n - i >= 8 && ml_report._lower(sb[i .. i + 7].asstring()) == "infinity"
                    e = i + 8
                end
                return [neg ? -ml_report._inf() : ml_report._inf(), e]
            end
            if w == "nan"
                var e = i + 3
                if e < n && sb[e] == 40       # nan(chars)
                    var j = e + 1
                    while j < n && ((sb[j] >= 48 && sb[j] <= 57) || (sb[j] >= 65 && sb[j] <= 90)
                                    || (sb[j] >= 97 && sb[j] <= 122) || sb[j] == 95)
                        j += 1
                    end
                    if j < n && sb[j] == 41  e = j + 1  end
                end
                return [ml_report._nan(), e]
            end
        end
        # hexadecimal: 0x then at least one hex digit (before or after the point)
        if rest >= 2 && sb[i] == 48 && (sb[i + 1] == 120 || sb[i + 1] == 88)
            var j = i + 2
            var has = false
            if j < n && ml_report._hexval(sb[j]) >= 0
                has = true
            elif j + 1 < n && sb[j] == 46 && ml_report._hexval(sb[j + 1]) >= 0
                has = true
            end
            if !has
                return [neg ? -0.0 : 0.0, i + 1]       # just the "0"
            end
            var m = 0
            var digits = 0
            var ex = 0
            while j < n && ml_report._hexval(sb[j]) >= 0
                if digits < 15
                    m = m * 16 + ml_report._hexval(sb[j])
                    if m != 0  digits += 1  end
                else
                    ex += 4
                end
                j += 1
            end
            if j < n && sb[j] == 46
                j += 1
                while j < n && ml_report._hexval(sb[j]) >= 0
                    if digits < 15
                        m = m * 16 + ml_report._hexval(sb[j])
                        if m != 0  digits += 1  end
                        ex -= 4
                    end
                    j += 1
                end
            end
            if j < n && (sb[j] == 112 || sb[j] == 80)
                var k = j + 1
                var eneg = false
                if k < n && (sb[k] == 43 || sb[k] == 45)
                    eneg = (sb[k] == 45)
                    k += 1
                end
                if k < n && sb[k] >= 48 && sb[k] <= 57
                    var ev = 0
                    while k < n && sb[k] >= 48 && sb[k] <= 57
                        if ev < 100000  ev = ev * 10 + (sb[k] - 48)  end
                        k += 1
                    end
                    ex += eneg ? -ev : ev
                    j = k
                end
            end
            var v = real(m)
            var steps = (ex < 0) ? -ex : ex
            if steps > 2200  steps = 2200  end
            for s: 1 .. steps
                v = (ex < 0) ? v * 0.5 : v * 2.0
            end
            return [neg ? -v : v, j]
        end
        # decimal
        var j = i
        var m = 0
        var nd = 0               # significant digits kept in m
        var ex = 0
        var any = false
        var exact = true
        while j < n && sb[j] >= 48 && sb[j] <= 57
            any = true
            if nd < 18
                m = m * 10 + (sb[j] - 48)
                if m != 0  nd += 1  end
            else
                ex += 1
                exact = false
            end
            j += 1
        end
        if j < n && sb[j] == 46
            var k = j + 1
            var frac = false
            while k < n && sb[k] >= 48 && sb[k] <= 57
                frac = true
                if nd < 18
                    m = m * 10 + (sb[k] - 48)
                    if m != 0  nd += 1  end
                    ex -= 1
                else
                    exact = false
                end
                k += 1
            end
            if any || frac
                any = true
                j = k
            end
        end
        if !any
            return nil
        end
        var ej = j
        if j < n && (sb[j] == 101 || sb[j] == 69)
            var k = j + 1
            var eneg = false
            if k < n && (sb[k] == 43 || sb[k] == 45)
                eneg = (sb[k] == 45)
                k += 1
            end
            if k < n && sb[k] >= 48 && sb[k] <= 57
                var ev = 0
                while k < n && sb[k] >= 48 && sb[k] <= 57
                    if ev < 100000  ev = ev * 10 + (sb[k] - 48)  end
                    k += 1
                end
                ex += eneg ? -ev : ev
                ej = k
            end
        end
        var val = 0.0
        if m == 0
            val = 0.0
        elif exact && m < 9007199254740992 && ex >= -22 && ex <= 22
            val = real(m)
            if ex < 0
                val = val / ml_report._p10(-ex)
            elif ex > 0
                val = val * ml_report._p10(ex)
            end
        else
            val = real(sb[i .. ej - 1].asstring())
        end
        return [neg ? -val : val, ej]
    end

    static def _lower(s)
        var b = bytes().fromstring(s)
        var o = bytes()
        for i: 0 .. size(b) - 1
            var c = b[i]
            o.add((c >= 65 && c <= 90) ? c + 32 : c, 1)
        end
        return o.asstring()
    end

    static def _empty_dict()
        return {"f": [], "n": 0, "hash": 0}
    end

    # ml_rep_parse(spec, max_payload) -> {"ok", "d", "err"}
    static def ml_rep_parse(spec, max_payload)
        var d = ml_report._empty_dict()
        if spec == nil
            return {"ok": false, "d": d, "err": "no spec"}
        end
        var src = bytes().fromstring(spec)
        var sb = bytes()                       # the spec, spaces removed, cut at SPEC_MAX
        var total = size(src)
        for i: 0 .. total - 1
            if sb.size() >= ml_report.SPEC_MAX  break  end
            if src[i] != 32  sb.add(src[i], 1)  end
        end
        var len = size(sb)
        d["hash"] = ml_report.ml_rep_crc16(sb)
        if len == 0
            return {"ok": true, "d": d, "err": ""}
        end
        var worst = ml_report.ML_REP_HDR
        import string
        var at = 0
        while at < len
            var e = at                         # strtok(","): empty items are skipped
            while e < len && sb[e] != 44  e += 1  end
            if e == at
                at = e + 1
                continue
            end
            var item = sb[at .. e - 1]
            at = e + 1
            if d["n"] >= ml_report.ML_REP_MAX_FIELDS
                return {"ok": false, "d": d,
                        "err": string.format("more than %d fields", ml_report.ML_REP_MAX_FIELDS)}
            end
            var il = size(item)
            var s1 = -1
            var s2 = -1
            for k: 0 .. il - 1
                if item[k] == 47
                    if s1 < 0
                        s1 = k
                    elif s2 < 0
                        s2 = k
                    end
                end
            end
            if s1 < 0 || s1 == 0 || s1 >= ml_report.ML_REP_NAME_MAX
                return {"ok": false, "d": d,
                        "err": string.format("field %d: NAME/resolution[/4]", d["n"] + 1)}
            end
            var name = item[0 .. s1 - 1].asstring()
            var rend = (s2 >= 0) ? s2 : il                 # the resolution text ends here
            var rb = item[s1 + 1 .. rend - 1]
            var rr = (size(rb) > 0) ? ml_report._strtod(rb, 0) : nil
            var res = (rr != nil) ? rr[0] : 0.0
            # C: end == start, or text left over, or !(res > 0)
            if rr == nil || rr[1] != size(rb) || !(res > 0.0)
                return {"ok": false, "d": d,
                        "err": string.format("%s: resolution must be > 0", name)}
            end
            var fsize = 2
            if s2 >= 0
                var sfx = item[s2 + 1 .. il - 1]
                if size(sfx) != 1 || sfx[0] != 52
                    return {"ok": false, "d": d,
                            "err": string.format("%s: size suffix is /4", name)}
                end
                fsize = 4
            end
            d["f"].push({"name": name, "res": res, "size": fsize})
            worst += 2 + fsize
            d["n"] += 1
        end
        if worst > max_payload
            return {"ok": false, "d": d,
                    "err": string.format("%u fields need up to %u bytes, one packet holds %u",
                                         d["n"], worst, max_payload)}
        end
        return {"ok": true, "d": d, "err": ""}
    end

    # ml_rep_build(d, seq, epoch, flags, get, cap) -> bytes; empty when cap is too small
    static def ml_rep_build(d, seq, epoch, flags, get, cap)
        var out = bytes()
        if cap == nil  cap = 0x7FFFFFFF  end
        if cap < ml_report.ML_REP_HDR
            return out
        end
        out.add(ml_report.ML_REP_MAGIC, 1)
        out.add(ml_report.ML_REP_VERSION, 1)
        out.add(d["hash"] & 0xFFFF, 2)
        out.add(seq & 0xFFFF, 2)
        out.add(epoch & 0xFFFFFFFF, 4)
        out.add(flags & 0xFF, 1)
        for i: 0 .. d["n"] - 1
            var f = d["f"][i]
            var rd = (get != nil) ? get(f["name"]) : nil
            if !isinstance(rd, list) || size(rd) < 2
                continue
            end
            var v = rd[0]
            if type(v) != "int" && type(v) != "real"
                continue
            end
            v = real(v)
            if !(v - v == 0.0)                 # NaN and the infinities: not a reading
                continue
            end
            if size(out) + 2 + f["size"] > cap
                return bytes()
            end
            var q = v / f["res"]
            var lim = (f["size"] == 2) ? 32767.0 : 2147483647.0
            q = (q > lim) ? lim : ((q < -lim) ? -lim : q)
            var r = int(q + ((q >= 0.0) ? 0.5 : -0.5))
            if r > int(lim)  r = int(lim)  end
            var age = rd[1]
            var ab = 255
            if (type(age) == "int" || type(age) == "real") && age >= 0 && age < 4294967295
                var mins = int(age) / 60
                ab = (mins >= 254) ? 254 : mins
            end
            out.add(i, 1)
            out.add(ab, 1)
            out.add(r & ((f["size"] == 2) ? 0xFFFF : 0xFFFFFFFF), f["size"])
        end
        return out
    end

    # report_port rule: 257 is the assigned ATAK_FORWARDER
    static def ml_report_port_refused(port)
        if port != 257
            return {"refused": false, "err": ""}
        end
        return {"refused": true,
                "err": "report_port 257 is Meshtastic's ATAK_FORWARDER; " +
                       "use 256 (PRIVATE_APP) or 258 to 511"}
    end
end

return ml_report
