# WiCAN add-ons

Add-ons give a WiCAN PRO extra features, such as talking to a device plugged into its USB
port. You don't need to program to install one. They are written in
[Berry](https://berry-lang.github.io/), a small scripting language.

An add-on can announce **events** (for example "a message arrived"), offer **actions**
(for example "send a message") and show **values**. You connect them on the WiCAN's
**Rules & Events** page and in its automation rules, where you set up "when this happens,
do that". An add-on never controls the car on its own: your rules and scripts decide what
the WiCAN does.

Add-ons need WiCAN PRO firmware 6.0.0-beta.1927 or later from
[overkillthemighty/wican-fw](https://github.com/overkillthemighty/wican-fw/releases).
MeatPi's own firmware does not run add-ons yet. This is a personal project, not supported
by MeatPi.

## Add-ons

| Add-on | What it does |
|---|---|
| [alpicool](addons/alpicool/README.md) | temperatures and voltage from Alpicool 12 V fridges over Bluetooth, with optional on/off and temperature commands |
| [ecoflow](addons/ecoflow/README.md) | battery, power in and out from an EcoFlow Delta 3 Plus over Bluetooth, with optional output switching |
| [meshtastic](addons/meshtastic/README.md) | commands to the car and car reports over a Meshtastic LoRa mesh, through a radio on the WiCAN's USB port |
| [probe](addons/probe/README.md) | writes what a USB or Bluetooth device reports to the SD card, so someone helping you remotely can see it; not for everyday use |
| [ridgid](addons/ridgid/README.md) | charge, voltage and temperature of RIDGID 18V OCTANE batteries over Bluetooth, as values in Home Assistant |
| [switchbot](addons/switchbot/README.md) | readings from SwitchBot Bluetooth thermometers (fridge, cabin, trailer) as values in Home Assistant |

## Installing an add-on

1. Download the add-on's `.wca` file from the [Releases](https://github.com/overkillthemighty/wican-addons/releases) page.
2. On the WiCAN's web page, open **Add-ons**, press **Install add-on** and pick the file.
   The WiCAN checks the whole package before it changes anything. An add-on that is
   already installed keeps its settings and the data it saved.
3. Restart the WiCAN when it offers to.

Each add-on's README says which permissions it asks for and why. Read them before you
install it.

## Making the package yourself

`tools/pack.py addons/<name> <out> --wca <folder>` (Python 3) writes
`<folder>/<id>-<version>.wca`. The package holds a copy of the add-on with the comments
taken out, so a large add-on fits the 96 KB the WiCAN allows. The same source always gives
the same bytes, so you can check a release's package against the source.

## Licence

GNU Affero General Public License v3, the same as the WiCAN firmware. See `LICENSE`.
