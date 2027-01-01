# ridgid: reads the values of a RIDGID 18V OCTANE battery (pure, no Bluetooth).
#
# The layouts are written from the public protocol notes of the
# 5ocworkshop/ridgid_battery project (docs/PROTOCOL.md, pack R8400806,
# firmware 02.00.07). All multi-byte numbers are big-endian unless said.
# Only reads: nothing here builds a command for the battery.

class rg_decode
    # the battery's own service and the characteristics read
    static SVC = "445f2252-f66d-4e4d-9ec6-8cf4ce917611"
    static STATE = "66b6ec62-eede-447c-8442-75ae2e98b8a9"    # 17 bytes
    static MODE = "997b6eca-111f-47e1-978f-c2f04e2f3e91"     # 8 bytes
    static CYCLES = "f9d8f84e-97fd-4783-bdc9-2dd15d63a3cd"   # 16 bytes
    static NAME_PREFIX = "RIDGID Battery"

    static MODES = {1: "idle", 2: "charging", 3: "discharging",
                    5: "protection lockout", 7: "defective"}

    # pack voltage (mV) -> estimated charge in %: the published 5-cell curve,
    # straight lines between its points. A battery under load reads low.
    static CURVE = [[15000, 0], [16899, 20], [17417, 25], [18667, 50],
                    [19074, 60], [20464, 100]]

    static def soc_from_mv(mv)
        var c = rg_decode.CURVE
        if mv <= c[0][0] return 0 end
        if mv >= c[size(c) - 1][0] return 100 end
        for i: 1 .. size(c) - 1
            if mv <= c[i][0]
                var lo = c[i - 1]
                var hi = c[i]
                var p = lo[1] + (mv - lo[0]) * (hi[1] - lo[1]) / real(hi[0] - lo[0])
                return int(p + 0.5)
            end
        end
        return 100
    end

    # BATTERY_PACK_CURRENT_STATE (17 bytes) -> map, or nil when too short
    static def state(b)
        if !isinstance(b, bytes) || size(b) < 17 return nil end
        var mv = b.geti(1, -2)
        return {
            "temp_c": b.geti(0, 1),
            "volts": mv / 1000.0,
            "soc": rg_decode.soc_from_mv(mv),
            "amp_hours": b.geti(3, -4) / 3600.0,       # charge moved, lifetime
            "leds": b.geti(7, 1),                      # the fuel gauge, 0..4
            "hours": b.geti(8, -4) / 3600.0,           # time in use, lifetime
            "amps": b.geti(12, -4) / 1000.0,           # now; signed
            "constant_current": b[16] >= 240,          # charging: CC, else CV
        }
    end

    # PACK_MODE_AND_PACK_STATUS (8 bytes) -> map, or nil
    static def mode(b)
        if !isinstance(b, bytes) || size(b) < 8 return nil end
        var m = b[0] & 0x0F
        var flags = b.get(1, 2) | (b[3] << 16)         # 24 bits, little-endian
        var name = rg_decode.MODES.find(m)
        return {
            "mode": m,
            "mode_name": name != nil ? name : "unknown",
            "asleep": (flags & (1 << 14)) != 0,
            "charge_complete": (flags & (1 << 10)) != 0,
            "below_10": (flags & (1 << 7)) != 0,
        }
    end

    # VOLTAGE_CURRENT_TEMPERATURE_SHUT_DOWN (16 bytes): bytes 14..15 are the
    # charge cycles -> int, or nil
    static def cycles(b)
        if !isinstance(b, bytes) || size(b) < 16 return nil end
        return b.geti(14, -2)
    end
end

return rg_decode
