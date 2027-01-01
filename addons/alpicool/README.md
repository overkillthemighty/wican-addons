# Alpicool fridges

Connects to an Alpicool 12 V compressor fridge over Bluetooth (written for the C40; other
fridges that use the Alpicool "CAR FRIDGE FREEZER" app should work too). It sends the
fridge's temperatures, set points, battery voltage and modes to Home Assistant, like any
other WiCAN value. Rule actions can switch the fridge on or off, set a zone's temperature
and change its modes, once you allow commands.

**Requirements:** WiCAN PRO firmware 6.0.0-beta.1935 or later (it fixes a memory bug this
add-on can hit), Bluetooth on, the **Full** Bluetooth memory profile (Bluetooth settings >
Memory profile), and an SD card for `trace.txt`.

## How it works

- The add-on holds one Bluetooth connection to the fridge at the address you set. If the
  connection drops, it connects again after 10 seconds, then waits up to a minute between
  tries.
- After the first connection it sends Bind, as the phone app does. The fridge shows APP for
  a few seconds. If the fridge does not answer within 5 seconds, the add-on goes on without
  it. Bind is sent once per start, not after each reconnect.
- Every "Read the fridge every" seconds (default 30), the add-on asks for the status. If
  the fridge does not answer three times in a row, the add-on connects again.
- While the WiCAN is connected, the fridge does not advertise and the phone app cannot
  connect. Turn the add-on off (or stop it) to use the app.

## Settings

| Setting | What it means |
|---|---|
| Bluetooth address | the fridge's address. Press **Find device**, tap the fridge in the list, then **Save** and restart the add-on. You can also type the address, for example `aa:bb:cc:dd:ee:ff`; if it ends in `random`, keep that word. Required. |
| Read the fridge every | seconds between status reads, 15 to 600. Default 30. |
| Bind on connect | send Bind after the first connection. On by default. |
| Allow commands | let rule actions change the fridge. Off by default. |

## Values

All temperatures are in the unit the fridge is set to (`fridge_unit`: 0 is °C, 1 is °F). A
value disappears from Home Assistant after three read intervals without a status.

| Value | Unit | What |
|---|---|---|
| `fridge_left_temp` | °C or °F | the temperature in the (left) zone now |
| `fridge_left_set` | °C or °F | its set point |
| `fridge_right_temp`, `fridge_right_set` | °C or °F | the same for the second zone; only on a fridge with two zones |
| `fridge_on` | | 1 on, 0 off |
| `fridge_eco` | | 1 Eco mode, 0 Max mode |
| `fridge_locked` | | 1 when the fridge's buttons are locked |
| `fridge_saver` | | battery protection: 0 low, 1 mid, 2 high |
| `fridge_battery_v` | V | the supply voltage, in tenths of a volt |
| `fridge_battery_pct` | % | the battery charge, when the fridge knows it |
| `fridge_unit` | | 0 °C, 1 °F |
| `fridge_run_status` | | a raw status byte that longer status frames carry; its meaning is not documented |

The fridge does not report whether the compressor is running.

The log shows `connected` and the first reading after each connection, for example
`reading: on 3°C set 2, 12.6 V, eco`. The add-on also keeps two values of its own: `link`
(`up`, `connecting`, `down`, or `no address`) and `last` (the latest reading).

## Actions

Use these in a rule's actions. All but `trace` need **Allow commands** on. Each command
is logged, written to the fridge, and then the status is read again; the log says whether
the fridge took it. One command at a time.

| Action | With | What |
|---|---|---|
| `alpicool.power` | `{"on": true}` or `{"on": false}` | switch the fridge on or off |
| `alpicool.set_temp` | `{"zone": "left", "temp": 4}` | set a zone's temperature, in the fridge's unit. `zone` is `left` (the default) or `right`. A value outside the fridge's range is moved to its nearest end, and the log says so. |
| `alpicool.mode` | any of `{"eco": true, "lock": false, "saver": "high"}` | Eco or Max mode, the button lock, and battery protection (`low`, `mid`, `high`, or 0, 1, 2), in one command |
| `alpicool.trace` | nothing | write `trace.txt` (below) |

`true` and `false` can also be written as `on`/`off`, `yes`/`no` or `1`/`0`.

## trace.txt (for remote diagnostics)

The add-on keeps the last 50 Bluetooth frames it sent and received in memory, with the time
of each (ms since boot), and the connection events. They are written to `trace.txt` in the
add-on's SD card folder (`/sd/addons/alpicool/`) when:

- the `alpicool.trace` action runs, or
- a command fails or the fridge does not take it, a write fails, the link ends during a
  command, or the fridge sends bytes the add-on cannot read. These automatic traces are
  written at most once a minute. Each one replaces the last.

The file holds the frames as hex, counters (statuses read, timeouts, bad checksums,
connects, drops), and the last status. It contains no Bluetooth address.

## Credits and license

The Bluetooth protocol was ported from
[alpicool_ha_ble](https://github.com/Gruni22/alpicool_ha_ble), a Home Assistant integration
for Alpicool fridges, under its MIT license:

> MIT License
>
> Copyright (c) 2026 Matthias Loichinger
>
> Permission is hereby granted, free of charge, to any person obtaining a copy of this
> software and associated documentation files (the "Software"), to deal in the Software
> without restriction, including without limitation the rights to use, copy, modify, merge,
> publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons
> to whom the Software is furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all copies or
> substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED,
> INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
> PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE
> FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
> OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
> DEALINGS IN THE SOFTWARE.

That project credits the protocol notes of
[BrassMonkeyFridgeMonitor](https://github.com/klightspeed/BrassMonkeyFridgeMonitor) and
[esphome-alpicool](https://github.com/neftaly/esphome-alpicool); the test frames in `test/`
come from its tests. Alpicool is a trademark of its owner; this add-on is not made or
supported by Alpicool.
