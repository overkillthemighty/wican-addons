# EcoFlow Delta 3 Plus

Connects to an EcoFlow Delta 3 Plus power station over Bluetooth. It sends the station's
battery charge, power in and out, solar input, remaining time, battery temperature and the
state of its AC, 12 V and USB outputs to Home Assistant, like any other WiCAN value. Rule
actions can switch those outputs once you allow commands.

This is a first version and has never talked to a real station. Expect to need the trace
file (see Testing on the real station). Don't rely on it for anything that matters yet.

**Requirements:** WiCAN PRO firmware 6.0.0-beta.1936 or later (its `crypto` module does the
login's key exchange and encryption, and it delivers every Bluetooth notification of a
report in order), Bluetooth on, the **Full** Bluetooth memory profile
(Bluetooth settings > Memory profile), and an SD card for `trace.txt`. You also need the
station's serial number and the user id of the EcoFlow account the station is bound to
(see About the user id, below).

## How it works

- The add-on holds one Bluetooth connection to the station at the address you set. If the
  connection drops, it connects again after 10 seconds, then waits up to a minute between
  tries. While the WiCAN holds the connection, the EcoFlow app cannot reach the station
  over Bluetooth.
- After connecting it logs in, as the EcoFlow app does. It finds the station's Bluetooth
  service (`services`), exchanges keys with it (`pubkey`), gets a session key (`keyinfo`),
  then sends the login made from your EcoFlow user id and the serial number (`status`,
  `auth`). Each step waits at most 10 seconds for the station's answer. The `stage` value
  shows the step, and `ok` once logged in. Details: the key exchange is ECDH on secp160r1,
  and the login is the MD5 of the user id and the serial number.
- Once logged in, the station sends its main reports by itself. Every 5 seconds the add-on
  also asks for the station report that carries the battery voltage, as ha-ef-ble does for
  this model. A report carries only what changed, so the add-on keeps the last value of
  each field and sends the values again every 30 seconds.
- When the station asks for the time, the add-on answers with the WiCAN's clock and the
  time zone you set, as the EcoFlow app does (at most once in 30 seconds). If the WiCAN's
  clock is not set yet, it does not answer, and the trace says so.
- If nothing at all comes from the station for 2 minutes, the add-on connects again.
- If the station refuses the login (a wrong user id or serial number, for example), the
  add-on writes `trace.txt` and tries again after 10 minutes. If a step is not answered,
  it tries again after the usual pause.

## Settings

| Setting | What it means |
|---|---|
| Bluetooth address | the station's address. Press **Find device**, tap the station in the list, then **Save** and restart the add-on. You can also type the address, for example `aa:bb:cc:dd:ee:ff`; if it ends in `random`, keep that word. Required. |
| Serial number | the station's serial number, on its label and in the EcoFlow app. A Delta 3 Plus's starts with `P351`. Required: it is part of the login. |
| EcoFlow user id | the user id of the EcoFlow account the station is bound to. Required. |
| Time zone (minutes from UTC) | the zone sent with the time when the station asks for it: -300 is UTC-5, 330 is UTC+5:30. Default 0 (UTC). Change it by hand for daylight saving time. |
| Allow commands | let rule actions switch the outputs. Off by default. |

The station also sends its serial number in its Bluetooth advertisement, but reading that
needs the `ble.scan` permission, so this add-on asks you for it instead.

**About the user id.** The station accepts a login only with the user id of the EcoFlow
account it is bound to in the EcoFlow app. The README of
[ha-ef-ble](https://github.com/rabits/ha-ef-ble) explains how to find it (its setup form
can log in to EcoFlow and fetch it). The add-on never writes the EcoFlow user id or the
login to the log or to `trace.txt`; it logs only whether it is set. It is stored like any
other add-on setting, so anyone who can open the WiCAN's settings page or its settings API
can read it. Keep it private: do not post it in an issue, a forum or a screenshot of the
settings page.

## Values

A value disappears from Home Assistant about 90 seconds after the connection to the station
is lost.

| Value | Unit | What |
|---|---|---|
| `ecoflow_soc` | % | battery charge (the station's overall figure) |
| `ecoflow_in_w` | W | total input power |
| `ecoflow_out_w` | W | total output power |
| `ecoflow_ac_in_w` | W | AC (mains) input power |
| `ecoflow_solar_w` | W | solar input: the DC inputs whose type the station reports as solar, both added up |
| `ecoflow_ac_on` | | 1 when the AC outputs are on, else 0 |
| `ecoflow_dc_on` | | 1 when the 12 V output is on, else 0 |
| `ecoflow_usb_on` | | 1 when the USB outputs are on, else 0 |
| `ecoflow_chg_min` | min | time to full charge, as the station estimates it |
| `ecoflow_dsg_min` | min | time to empty, as the station estimates it |
| `ecoflow_temp` | °C | the battery's highest cell temperature |
| `ecoflow_batt_v` | V | the battery pack's voltage, from the 5-second station report |

The add-on uses 12 names of the shared value pool. Scripts and other add-ons publish into
the same pool, which holds 18 names by default (the AutoPID setting `script_values_max`,
up to 64). If other add-ons or scripts also publish values, raise it. The pack current is
read too, but only kept for `trace.txt`.

The add-on also keeps three values of its own, which do not count against the pool:
`link` (`up`, `connecting`, `down`, or `not set up`), `stage` (the login step, `ok` once
logged in, or `failed`) and `last` (a summary of the latest report, for example
`78 %, in 0 W, out 35 W, ac on, dc off, usb on`).

## Actions

Use these in a rule's actions. All but `trace` need **Allow commands** on, and the station
must be logged in (`stage` is `ok`). Each command is logged and sent; the log then says
whether the station took it, from the reports that follow (within 15 seconds). One command
at a time.

| Action | With | What |
|---|---|---|
| `ecoflow.ac_out` | `{"on": true}` or `{"on": false}` | switch the AC outputs on or off |
| `ecoflow.dc_out` | `{"on": true}` or `{"on": false}` | switch the 12 V output on or off |
| `ecoflow.usb_out` | `{"on": true}` or `{"on": false}` | switch the USB outputs on or off |
| `ecoflow.trace` | nothing | write `trace.txt` (below) |

`true` and `false` can also be written as `on`/`off`, `yes`/`no` or `1`/`0`.

## trace.txt (for remote diagnostics)

The add-on keeps the last 80 Bluetooth frames it sent and received in memory, with the time
of each (ms since boot), and the connection and login events. Packets are shown decrypted,
as `src>dst set:id` and the payload in hex (the first 400 bytes). They are written to
`trace.txt` in the add-on's SD card folder (`/sd/addons/ecoflow/`) when:

- the `ecoflow.trace` action runs, or
- the login fails, a packet or report cannot be read, a command fails or the station does
  not take it, or the link ends during a command. These automatic traces are written at
  most once a minute. Each one replaces the last.

The file starts with the step the login reached, the last error, the Bluetooth
characteristics and MTU in use, counters (reports, packets that could not be read, bytes
skipped, gaps in the notifications, logins, connects, drops) and the station's last known
state.

It never holds the EcoFlow user id, the login, the shared secret or the session key, only
their lengths. Of the serial number it holds only the first four characters (the model).
It does not hold the station's Bluetooth address. It does hold the public keys of the key
exchange, which are public by design.

## Known limits

- A report is up to about 350 bytes, so the station sends it in two Bluetooth
  notifications. If the add-on falls behind, the firmware drops the oldest, the add-on
  throws away the half-read report and waits for the next, and `gaps` in `trace.txt` goes
  up. An occasional gap is harmless; many mean the WiCAN is too busy.
- The time zone is a setting of its own: the WiCAN has no time zone of its own to send.

## Testing on the real station

1. Fill in the three required settings (**Bluetooth address**, **Serial number**,
   **EcoFlow user id**). Leave **Allow commands** off at first. Then restart the add-on
   and watch the Logs page. Close the EcoFlow app on your phone, or it holds
   the station's only Bluetooth connection.
2. Within a few seconds the log should say `connected (mtu ...)`, then, within a second or
   two, `logged in (the station accepted the login)`. The `stage` value shows each step on
   the way: `services` (looking for the station's Bluetooth service), `pubkey` (exchanging
   keys), `keyinfo` (getting the session key), `status` and `auth` (logging in), then `ok`.
3. If it stops at a step, the log says that the login failed, the step it reached and why,
   and the add-on writes `trace.txt`. The reasons, and what to do:
   - `no answer in 10 s`: the station did not answer that step. Close the EcoFlow app,
     and check that the station is on and in range.
   - `wrong EcoFlow user id or serial number (WrongKey)`: check both settings.
   - `the station is bound to a different EcoFlow account than this user id`: check
     **EcoFlow user id**.
   - `set the station up in the EcoFlow app first`: bind it in the app once, then restart
     the add-on.
   - `the station has too many devices paired`: remove one in the EcoFlow app.
   - `the station wants a new login (NeedRefreshToken)`, `an internal error of the
     station`, `the station could not read the login`: the add-on tries again in 10
     minutes. If it keeps failing, send the trace.
   - `the station refused the login (code xx)`: a reason the add-on does not know. Run
     `ecoflow.trace` and send the file.
   - `no EcoFlow characteristics`: the add-on found the station but not the Bluetooth
     service it expects. Send the trace: it lists the services it found.

   After a refused login the add-on waits 10 minutes before it tries again.
4. Once logged in, the values (`ecoflow_soc` and the others) should appear within a few
   seconds, and the log shows the first reading, for example
   `reading: 99 %, in 0 W, out 0 W, ac on, dc off, usb on`. Compare it with the station's screen
   or the app.
5. To try the outputs, turn **Allow commands** on, restart the add-on, and run
   `ecoflow.dc_out` with `{"on": true}` from a rule. The log says `dc_out: took` or
   `dc_out: did not take`.
6. Whenever something looks wrong, run the action `ecoflow.trace` and get
   `/sd/addons/ecoflow/trace.txt` from the File Manager. Send it to whoever is helping you
   test, or attach it to an issue at https://github.com/overkillthemighty/wican-addons/issues.
   The trace holds the Bluetooth frames, the login steps and the station's readings, and
   the first four characters of the serial number. It does not hold the EcoFlow user id,
   the keys or the station's Bluetooth address (see trace.txt above).

## Credits and license

The Bluetooth protocol (the login, the frames, the key table in `keydata.be` and the report
fields) was ported from [ha-ef-ble](https://github.com/rabits/ha-ef-ble), the unofficial
EcoFlow Bluetooth integration for Home Assistant, under the Apache License, Version 2.0. See
`NOTICE` for what was ported and the copyright line of that project's license. The test
vectors in `test/` come from its code and its tests. EcoFlow is a trademark of its owner;
this add-on is not made or supported by EcoFlow.
