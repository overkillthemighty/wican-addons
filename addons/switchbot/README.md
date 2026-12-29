# SwitchBot thermometers

This add-on reads SwitchBot thermometers near the WiCAN over Bluetooth and sends their
readings to Home Assistant (or MQTT) like any other car value. Use it for a fridge or
freezer in a camper, the cabin, a trailer, or a pet carrier.

It only listens: the thermometers broadcast their readings, and the add-on never connects
to them or sends them anything. There is no pairing, and the SwitchBot app keeps working.

Supported: SwitchBot Meter, Meter Plus, Indoor/Outdoor Thermo-Hygrometer and Meter Pro.

## What you need

- A **WiCAN PRO** running firmware **6.0.0-beta.1927 or later** from
  [overkillthemighty/wican-fw](https://github.com/overkillthemighty/wican-fw/releases).
- In the WiCAN's Bluetooth settings: Bluetooth **on**, and **Memory profile** set to
  **Full** (Lean has no scanning), then a restart. The Add-ons page shows a banner when one
  of these is missing.

## Install

1. Download `switchbot-<version>.wca` from the
   [Releases](https://github.com/overkillthemighty/wican-addons/releases) page.
2. On the WiCAN's web page, open **Add-ons**, press **Install add-on** and pick the file.
3. Restart the WiCAN when it offers to.
4. Open the add-on's **Settings**, name your thermometers (below), save, and restart
   again. Settings take effect at a restart.

The add-on asks for two permissions:

| Permission | Why |
|---|---|
| `ble.scan` | listen for the thermometers' Bluetooth broadcasts |
| `publish` | add the readings to the WiCAN's value table, so Home Assistant and MQTT get them |

## Settings

**Thermometers** holds up to 16 rows. Each row has:

| Column | What to put |
|---|---|
| Name | what the thermometer is called in Home Assistant, for example `FREEZER`: letters, digits and `_`, up to 26. Names are made upper case, so `freezer` becomes `FREEZER`. Its values are `FREEZER_TEMP`, `FREEZER_HUM` and `FREEZER_BATT`. |
| Bluetooth address | optional. The SwitchBot app shows it in the device's settings. Without one, the row takes the next SwitchBot thermometer it hears. |

With one thermometer you can leave the address empty: the first row is `SWITCHBOT_1` by
default and takes the first thermometer heard. With several thermometers, enter each
address. Without addresses, the rows are given out in the order the thermometers are first
heard after a restart, so a row may get a different thermometer next time.

Each name and each address can be used once. A row that repeats one is left out, and the
log says so.

**What to send to Home Assistant**: switch off the values you don't need.

| Setting | Value | Unit |
|---|---|---|
| Temperature (_TEMP) | `<NAME>_TEMP` | °C |
| Humidity (_HUM) | `<NAME>_HUM` | % |
| Battery (_BATT) | `<NAME>_BATT` | %, only from thermometers that send it |

**Advanced** (press Show advanced): "Most readings handled per second" (default 5). Lower it if the WiCAN gets
slow while the add-on runs.

### More than 6 thermometers

The WiCAN holds 18 values from scripts and add-ons by default. Each thermometer uses up to
3, so 6 thermometers with all three values fill it. Switch off
values you don't need, or raise **script_values_max** (All Settings > AutoPID > Show
advanced, up to 64) and restart. Above the limit the add-on's log says so; the values
already sent keep updating.

## In Home Assistant

The values arrive through the same path as the car's values. With the WiCAN integration
they show up as sensors, for example `FREEZER_TEMP`. With MQTT they are in the same
messages as the car's values.

A value expires 15 minutes after its last reading, so a thermometer that is out of range or
has a flat battery shows as unavailable instead of an old reading.

## Check that it works

Open **Add-ons**. The add-on shows these values (`devices` is 0 and `last` empty until
the first reading):

| Value | Meaning |
|---|---|
| `scanning` | true while it listens |
| `devices` | thermometers heard since the last restart |
| `last` | the latest reading, for example `FREEZER 3.4 C 61 %` |

## Things to know

- The add-on hears nothing while a device is connected to the WiCAN's own Wi-Fi, while the
  WiCAN sleeps, and in its setup mode. Bluetooth is off at those times.
- Each thermometer sends a reading every few seconds. Home Assistant gets the latest one
  when the WiCAN next sends its values.
- Range is that of Bluetooth: a few metres through walls, less through a fridge door.
- The add-on never writes Bluetooth addresses to the log, only the last few characters when
  it gives a free row to a new thermometer.

## Licence

GNU Affero General Public License v3, the same as the WiCAN firmware.
