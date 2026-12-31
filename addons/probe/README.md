# Device probe

Writes what a device offers into files on the SD card, so someone helping you remotely can see
it. It reads nothing from the device and changes nothing: it only asks what is there.

**Requirements:** WiCAN PRO firmware 6.0.0-beta.1935 or later, an SD card, and for the
Bluetooth report, Bluetooth on.

## What it writes

Both files go to the add-on's SD card folder, `addons/probe/`. Download them from the File
Manager.

| File | When | What |
|---|---|---|
| `usb.json` | at start, and by the action `probe.usb_report` | what is plugged into the USB port: its USB ids, class, product name, and each interface with its endpoints and the driver the WiCAN uses for it |
| `ble.json` | by the action `probe.ble_report` | the services and characteristics of the Bluetooth device in **Bluetooth address**, with what each characteristic allows (read, write, notify ...) and the connection's MTU |

The files hold no Bluetooth address and no serial number. A new report replaces the last one,
so rename a file after downloading it if you want to keep it.

## Settings

| Setting | What it means |
|---|---|
| Bluetooth address | the device for `ble.json`, like `aa:bb:cc:dd:ee:ff`. |
| Random address | on only if your scanner app shows a random address type. |

## Running a report

From a rule's actions, or from the Scripts page:

```
action("probe.ble_report")
```

The log says `wrote ble.json` when it is done, or why it could not connect. The device must
be in range, and its phone app closed: most devices accept one connection at a time.

## Licence

GNU Affero General Public License v3, the same as the WiCAN firmware.
