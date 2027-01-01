# RIDGID OCTANE batteries

Reads RIDGID 18V OCTANE batteries that have Bluetooth, and sends their charge, voltage and
temperature to Home Assistant, like any other WiCAN value. It only reads: nothing on the
battery is changed.

**Needs** WiCAN PRO firmware 6.0.0-beta.1939 or later,
Bluetooth on, and the **Full** Bluetooth memory profile (Bluetooth
settings > Memory profile).

## How it works

- A Bluetooth scan listens for batteries that are awake. They advertise as "RIDGID Battery".
- Every "Read each battery every" seconds (default 300), each battery heard in the last
  minute gets a short connection: the add-on reads two values (three with charge cycles on)
  and disconnects. The firmware ends the connection after 15 seconds at most.
- A battery turns its Bluetooth off when it is idle. To wake it, press its gauge button for
  3 to 5 seconds (the blue light comes on), or put it on a charger.
- A battery does not advertise while the RIDGID app on a phone is connected to it. Close
  the app first.

## Settings

| Setting | What it means |
|---|---|
| Battery 1 to 4: Name | What the battery is called in Home Assistant, for example `SHOP_9AH` (letters, digits and `_`, up to 26 characters). Leave it empty for a battery you don't use. |
| Battery 1 to 4: Bluetooth address | Optional. Press **Find device** with the battery awake, tap it in the list, then **Save** and restart the add-on. Only RIDGID batteries are listed. With no address, the battery takes the next RIDGID battery heard. |
| Read each battery every | seconds between reads of one battery, 60 to 3600. Default 300. |
| Charge (_SOC) | the charge in %, estimated from the voltage. On by default. |
| Voltage (_V) | the pack voltage. On by default. |
| Temperature (_TEMP) | the pack temperature in °C. On by default. |
| Current (_A) | the current flowing now, in amps, positive while the battery powers a tool. Off by default. |
| Charge cycles (_CYCLES) | how many times the battery was charged. Off by default; it adds a third read. |

The values appear as `<NAME>_SOC`, `<NAME>_V` and so on. A value disappears from Home
Assistant when its battery has not been read for three times the interval (at least 15
minutes), for example because the battery went to sleep.

The add-on's own values on the Add-ons page: `scanning`, `awake` (batteries heard in the
last minute) and `last` (the latest reading, for example `SHOP_9AH 90% 20.10 V 25 C idle`).

## About the charge

The battery does not report a charge in %. The add-on estimates it from the pack voltage
with the published 5-cell curve (20.46 V and up is full, 18.67 V is about 50 %, 16.90 V and
below needs charging). While the battery powers a tool or charges, the voltage moves, so the
estimate is only good for a resting battery.

## Credits

The value layouts come from the public protocol notes of the
[ridgid_battery](https://github.com/5ocworkshop/ridgid_battery) project. This add-on's code
is written from those notes. The layouts were decoded on one pack model (R8400806); other
packs may differ. RIDGID and OCTANE are trademarks of their owner; this add-on is not made
or supported by RIDGID.
