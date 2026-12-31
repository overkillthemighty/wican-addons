# Meshtastic link

This add-on lets a WiCAN PRO talk over a [Meshtastic](https://meshtastic.org/) LoRa mesh,
through a Meshtastic radio plugged into the WiCAN's USB port. With it you can:

- **send commands to the car** as Meshtastic direct messages, from the Meshtastic app on
  your phone or from Home Assistant. Only the nodes you list are answered, and each
  message is checked against that node's encryption key. Commands that do something to
  the car need a one-time code first.
- **get car values in Home Assistant when the car is away from Wi-Fi**: up to 40 values
  (charge, fuel, temperatures, tire pressures and so on) in one small message every few
  minutes. They update the same sensors the Wi-Fi connection does.

The radio keeps its normal Meshtastic firmware, and you keep managing it with the
Meshtastic app. The add-on only reads the radio's settings; it never changes them.

What a command does is up to you: every command runs a script you write, named after it.
The add-on itself never touches the car (your scripts can; see [Security](#security)).

## Contents

1. [What you need](#what-you-need)
2. [Set up the radio](#set-up-the-radio)
3. [Install the add-on](#install-the-add-on)
4. [Settings](#settings)
5. [Commands: scripts and the rule](#commands-scripts-and-the-rule)
6. [Using commands](#using-commands)
7. [Reports](#reports)
8. [Home Assistant](#home-assistant)
9. [Check that it works](#check-that-it-works)
10. [Troubleshooting](#troubleshooting)
11. [Security](#security)
12. [For script and add-on authors](#for-script-and-add-on-authors)

## What you need

- A **WiCAN PRO** running firmware **6.0.0-beta.1927 or later** from
  [overkillthemighty/wican-fw](https://github.com/overkillthemighty/wican-fw/releases).
  MeatPi's own firmware does not run add-ons yet.
- A **Meshtastic radio with USB**. Tested: Heltec LoRa 32 V3. Other radios that appear as
  a USB serial device may work but are untested.
- A **USB cable that carries data**. Many USB-C cables only charge.
- At least one other Meshtastic radio on the same mesh, such as your phone's radio.
- For Home Assistant: the
  [Meshtastic integration](https://github.com/meshtastic/home-assistant) connected to a
  radio at home, and the **WiCAN integration** if you want its sensors updated.
- Every radio involved (the car's, your phone's, Home Assistant's) on Meshtastic firmware
  **2.8 or newer**, so that direct messages are encrypted to each radio's own key.

## Set up the radio

Do this in the Meshtastic app **before** you plug the radio into the WiCAN. Once it is
plugged into the WiCAN, you cannot connect it to your phone or computer over USB.

1. **Update** the radio to Meshtastic 2.8 or newer. An update that erases the radio puts
   every setting back to its default, so do the rest of this list afterwards.
2. Set the LoRa **region**, **modem preset** and **channels** exactly as on your other
   radios. A radio with no region set does not transmit at all, and radios with a
   different preset or channel key cannot hear each other. Set the hop limit (how many
   radios may repeat a message) to 3 or more; 7 is the maximum.
3. Add your phone radio's public key as an **admin key** (Security settings), so you can
   still manage this radio over the mesh once it is in the car.
4. Recommended for a radio that lives on the WiCAN. If one of these is not set, the
   add-on's `warnings` value shows the code in brackets (see
   [Check that it works](#check-that-it-works)):
   - **Bluetooth off.** A phone connected over Bluetooth could control the radio and would
     compete with the WiCAN for incoming messages. Do this after steps 5 and 6, because the
     app needs Bluetooth or USB for them. (`bluetooth_on`, `bluetooth_no_pin`)
   - **Wi-Fi off and MQTT off.** (`wifi_on`, `mqtt_on`)
   - **No Store & Forward server.** It keeps incoming text messages and never passes them
     on to the WiCAN. (`store_forward_server`)
   - **No legacy admin channel.** (`admin_channel`)
   - Role **CLIENT**, rebroadcast mode **ALL** (or CORE_PORTNUMS_ONLY), power saving off.
     (`no_rebroadcast`, `power_saving`)
5. **Back up the radio's private key** (Security settings). See
   [If the radio gets a new key](#if-the-radio-gets-a-new-key).
6. Make sure the radios that will talk to each other **know each other's keys** (below).
7. Plug the radio into the WiCAN's USB port.

### Exchanging keys

Everything the add-on sends is encrypted to the receiving radio's key, and the radio
refuses to send at all when it does not have that key. So the car's radio and every radio
it talks to (your phone's, Home Assistant's) must have heard each other's **node info**.
Any of these does it:

- In the Meshtastic app, connected to either radio, open the other radio in the node list
  and choose **Exchange user info**.
- Send a message on a channel both radios share. A radio that does not know the sender yet
  answers with its own node info and asks for the sender's.
- Wait: radios broadcast their node info every few hours.

The add-on's `pki_refused` value counts messages the radio refused for want of a key. Once
it stops rising, the keys are in place.

### If the radio gets a new key

A Meshtastic update that erases the radio, or a factory reset, gives it a **new key pair**
(and, on 2.8, a new node id) and puts every setting back to its default. Then:

1. Set it up again (steps 2 to 4 above), or restore the private key you backed up.
2. In Home Assistant, put the new node id into the automations and scripts made from the
   blueprints below.
3. Let the radios exchange keys again. Radios that still hold the old key for this node may
   need the node removed from their node list first.

The add-on's own list of allowed nodes holds the *other* radios' keys, so it needs no
change.

## Install the add-on

1. Download `meshtastic-<version>.wca` from this repository's
   [Releases](https://github.com/overkillthemighty/wican-addons/releases) page.
2. On the WiCAN's web page, open **Add-ons**, press **Install add-on** and pick the file.
3. Restart the WiCAN when it offers to.
4. Open the add-on's **Settings**, fill them in (next section), save, and restart the
   WiCAN again. Settings take effect at a restart. Leave "Answer at once" and "Ask for a
   code first" empty for now: they offer only scripts that exist.
5. Add the rule and the scripts, then fill in the two command lists (see
   [Commands: scripts and the rule](#commands-scripts-and-the-rule)). Restart once at the
   end.

The add-on asks for two permissions:

| Permission | Why |
|---|---|
| `serial` | to use the radio on the USB port |
| `values.read` | to read the car values that reports carry, and the value in "Car value that shows whether the car is on" |

`values.read` lets an add-on read every value the WiCAN has, including the car's position
if you poll one. This add-on reads only the values you name in its settings.

## Settings

Open **Add-ons**, then the add-on's **Settings**.

### Radio

| Setting | What to put |
|---|---|
| Use the Meshtastic radio | On |

### Who may send commands

**Allowed nodes** holds up to 4 rows, one for each Meshtastic node that may send
commands, such as your phone's radio or Home Assistant's radio. Direct messages from any
other node are ignored and get no answer.

| Column | What to put |
|---|---|
| Name | what you call this node: letters, digits and `_`, for example `phone` or `ha`. It is what scripts see as the sender, and what "Send reports to" offers. |
| Node | the radio's node id, for example `!a1b2c3d4`. The Meshtastic app shows it in the node's details. |
| Public key | the radio's public key, as the Meshtastic app shows it (Security settings of that radio, or the node's details). Paste it as it is. |

Another way to get a radio's key: send the car's radio a direct message from it. A radio
that is not in the list, or whose key is missing, is logged in the WiCAN's log as
`DM from !a1b2c3d4 key 0123...` (once a minute per radio). You can paste that key as it
is.

Add your Home Assistant radio here too if you want reports or commands from Home
Assistant.

### Commands

A command is a word. The add-on runs the script named `mesh_` followed by that word,
for example `mesh_STATUS` for `STATUS`. Both lists offer the `mesh_` scripts you have.

| Setting | What it means |
|---|---|
| Answer at once | Commands that only read, such as `STATUS`, `HELP` or `REPORT`. An allowed node gets an answer straight away, at most one every 10 seconds. Default `STATUS,HELP,REPORT`, the example scripts below. |
| Ask for a code first | Commands that do something to the car, such as `LOCK` or `START`. The WiCAN answers with a code, and the sender sends the code back (see [Using commands](#using-commands)). Leave it empty to ask for a code on every word that is not under "Answer at once". A command can be in only one of the two lists: one in both asks for a code, and the add-on shows an error until you remove it from one. |

### Reports

| Setting | What it means |
|---|---|
| Send reports to | the one entry from "Allowed nodes" that gets reports, usually your Home Assistant radio. "Nobody" sends no reports. |
| Car value that shows whether the car is on | a value that tells whether the car is on, such as a power mode or engine speed. Empty: the car counts as always on. If no reading arrives for 5 minutes, the car counts as off. |
| The car is on when that value | `is above`, `is at most`, `equals` or `does not equal` the number below. Default `is above`. Shown once you pick a car value. |
| This number | the number to compare with. Default `0`, so by default the car is on while the value is above 0. For a mode where 3 means off, pick `does not equal` and `3`. |
| While the car is off, at most one report every | seconds between reports while the car is off, to save the 12 V battery. 0 means no limit. A report asked for by a command is always sent. |

### Advanced

| Setting | Default | What it means |
|---|---|---|
| Only accept nodes whose public key is listed | on | Leave it on. Off: a message from an allowed node id is trusted even without a key, and anyone can fake that. |
| Say why a command was refused | on | the sender gets a short reason, such as `LOCK refused: no such command` |
| Clock window for timed commands | 180 s | how far the time at the end of a timed command may be from the WiCAN's clock (see [Timed commands](#timed-commands)) |
| Report values | empty | what reports carry (see [Reports](#reports)) |
| Report retries | 3 | how often a report the receiver did not confirm is sent again, with fresh values |
| Wait for an answer to a report | 60 s | how long to wait for that confirmation |
| Report port | 256 | the Meshtastic port reports use. Change it only together with the receiving side. |
| Maximum hops | 0 | how many radios a message may pass through; 0 uses the radio's own setting |
| Check the radio every | 300 s | how often the add-on checks that the radio still answers |

## Commands: scripts and the rule

Each command needs a script, and one rule connects them all.

### 1. Add the rule (once)

The add-on announces every accepted command as the event `meshtastic.cmd`. This one rule
turns each command word into its script, so you never need another rule for a new
command.

Add the rule after the add-on has run once: the WiCAN accepts a rule only for an event
that exists, and the add-on's events exist while it runs.

```json
{"name": "meshtastic_dispatch", "enabled": true,
 "on": "meshtastic.cmd", "do": "script.run", "with": {"name": "mesh_${cmd}"}}
```

Open **All Settings > Automation rules**, add the rule inside the `rules` list (separate
it from other rules with a comma), and save. The Rules & Events page cannot create this
rule yet, because it does not accept `mesh_${cmd}` as a script name. The file is
[examples/rules/meshtastic_dispatch.json](examples/rules/meshtastic_dispatch.json).

### 2. Add scripts

On the **Scripts** page, create one script per command, named `mesh_` and the word in
capitals. Examples to start from, in [examples/scripts/](examples/scripts/):

| Script | Put the word under | What it does |
|---|---|---|
| [mesh_STATUS](examples/scripts/mesh_STATUS.be) | Answer at once | answers with a few values; change them to your car's |
| [mesh_HELP](examples/scripts/mesh_HELP.be) | Answer at once | answers with the list of commands |
| [mesh_REPORT](examples/scripts/mesh_REPORT.be) | Answer at once | sends one report now |
| [mesh_ECHO](examples/scripts/mesh_ECHO.be) | Ask for a code first | answers with what it received: a safe way to try codes |
| [mesh_TEMPLATE](examples/scripts/mesh_TEMPLATE.be) | Ask for a code first | a starting point for your own command: copy it and rename it (it accepts `on` or `off` after the word; change that check) |

A script answers the sender with the add-on's `meshtastic.send` action:

```berry
import global
def answer(text)
  if !global.contains('evt_from') return end   # run by hand: nobody to answer
  action('meshtastic.send', {'to': str(global.evt_from), 'text': text})
end
answer('hello')
```

What the script gets from the command, as globals:

| Global | What | Example |
|---|---|---|
| `evt_cmd` | the word, in capitals | `ECHO` |
| `evt_args` | the words after it (up to 47 characters), or `''` | `hello` |
| `evt_sender` | the name in "Allowed nodes" | `phone` |
| `evt_from` | the sender's node id | `!a1b2c3d4` |
| `evt_t` | the time sent with a timed command, else 0 | `1798000000` |

Keep answers under about 200 characters: that is what one Meshtastic text message holds.

Then add the word to "Answer at once" or "Ask for a code first", save, and restart.

## Using commands

Send a **direct message** to the car's radio, from a radio in "Allowed nodes".

**Commands under "Answer at once"**: send the word, for example `status`. Capitals do not
matter.

**Commands under "Ask for a code first"** need proof that the message is new, so that a
recording of it cannot be played back later:

| You send | The WiCAN answers |
|---|---|
| `lock` | `LOCK 482193` |
| `LOCK 482193` (send its answer back), or just `482193` | whatever the `mesh_LOCK` script answers |

- The answer is exactly what to send back. You can also send only the 6-digit code: a code
  on its own answers the latest code the WiCAN sent you. A full stop or other punctuation
  your keyboard adds at the end is ignored.
- A code works once, for 2 minutes, only for the radio that asked and only for that
  command with the same words.
- Asking again while a code is still valid sends the same code again. The WiCAN sends you
  at most one code every 20 seconds, so wait a moment if you get no answer.
- After 3 wrong codes in a row, codes are locked for that radio for 10 minutes, and longer
  if it happens again (up to 24 hours). The WiCAN tells you once:
  `too many wrong codes: codes are locked for 10 min, wait and then send the command word again`.
  Timed commands still work during a lockout.

### Timed commands

This form is for automations, not for typing on a phone. Instead of a code, a command can
end with the current Unix time (seconds since 1970),
for example `lock 1798000000`. It runs at once if that time is within "Clock window for
timed commands" (180 s) of the WiCAN's clock, and only once: a second message with the
same or an older time is ignored. This is the form for automations such as Home Assistant.
The WiCAN must know the time. Right after a restart with no network it may not, so use a
code then.

### Refusals

With "Say why a command was refused" on, a refused command gets a short reason:

| Answer | Why |
|---|---|
| `LOCK refused: no such command` | the word is in neither list (when "Ask for a code first" is not empty) |
| `LOCK refused: wrong or old code, send the word for a new code` | the code was wrong, used, or older than 2 minutes |
| `LOCK refused: no clock yet, send just the word for a code` | a timed command, but the WiCAN does not know the time yet |
| `LOCK refused: your clock is ahead, send just the word for a code` | the time in the command is ahead of the WiCAN's clock by more than the window |
| `LOCK refused: ...` (other) | rare cases, such as a message that is not a command at all |

These get no answer at all: messages from radios not in "Allowed nodes" or without the
right key, a timed command that is too old or was already used, and messages during a
lockout.

## Reports

A report is one small coded message with the values you choose, sent to "Send reports
to". It holds up to 40 values. Home Assistant decodes it with the blueprint below.

### What a report carries

Set **Report values** (Advanced) to a list of values, separated by commas. Each is
`NAME/step`:

- `NAME` is the same name as on the AutoPID page and in rules (`${...}`): an AutoPID name
  such as `SOC` or `FUEL`, or a WiCAN value such as `battery.voltage`.
- `step` is the smallest change sent. `SOC/0.1` sends 85.37 as 85.4. A value is sent as a
  whole number of steps, between -32767 and 32767 steps.
- A third part, `/4`, stores the value in 4 bytes instead of 2. Use it for a value that
  can pass 32767 steps, such as an odometer: `ODOMETER/1/4`.

Example: `SOC/0.1,FUEL/0.5,battery.voltage/0.01,ODOMETER/1/4`.

One Meshtastic message holds 233 bytes. A report takes 11 bytes, plus 4 bytes
per value and 6 bytes per `/4` value, so 40 values fit unless many of them use `/4`.

**Home Assistant needs an exact copy of this list.** A report made from a different list
is refused there, never decoded wrong. A value with no reading is left out of the report.
Each value carries the age of its reading in minutes.

### When reports are sent

A report is sent when a rule runs the add-on's action `meshtastic.report`. Add a timer and
a rule in **All Settings**, then **Automation rules**:

```json
"timers": [{"name": "mesh_report", "period_s": 120}],
"rules": [
  {"name": "meshtastic_report", "enabled": true,
   "on": "timer.tick", "match": {"timer": "mesh_report"},
   "do": "meshtastic.report", "with": {}}
]
```

(Keep your other timers and rules: add these to the lists, separated by commas. The file
is [examples/rules/meshtastic_report.json](examples/rules/meshtastic_report.json).) On the
**Rules & Events** page
the same rule is the trigger "Every N seconds" with the action "Send a telemetry report".

**Only while away from Wi-Fi**: add a condition, so nothing goes over the mesh while the
WiCAN can reach Home Assistant directly
([examples/rules/meshtastic_report_offline.json](examples/rules/meshtastic_report_offline.json)):

```json
"when": [{"value": "${wifi.connected}", "op": "==", "val": false}]
```

**Pacing**: set "Car value that shows whether the car is on" to a value, and "While the car is
off, at most one report every" to 900. The rule above then sends every 2 minutes while the
car is on and every 15 minutes while it is off.

A report the receiver does not confirm is sent again ("Report retries", "Wait for an answer
to a report"), each time with fresh values. The values `reports_acked` and `reports_failed`
count the outcomes.

The `REPORT` command ([mesh_REPORT](examples/scripts/mesh_REPORT.be)) sends one at once,
whatever the pacing.

## Home Assistant

Two blueprints are in [ha/](ha/). To import one, open the file on GitHub, press **Raw**,
copy the address from the browser, and paste it into Home Assistant under **Settings >
Automations & Scenes > Blueprints > Import Blueprint**.

### Reports into Home Assistant

[ha/wican_meshtastic_telemetry.yaml](ha/wican_meshtastic_telemetry.yaml) decodes reports.
Every report fires the event `wican_mesh_telemetry` with its values. With the WiCAN
integration's webhook set, the integration's sensors update as if the car were on Wi-Fi.

1. Skip this step if you only want the event `wican_mesh_telemetry`. To update the WiCAN
   integration's sensors, add this to `configuration.yaml` once, then reload "RESTful
   command" (Developer tools > YAML):

   ```yaml
   rest_command:
     wican_mesh_forward:
       url: "{{ url }}"
       method: POST
       content_type: "application/json"
       headers:
         X-Forwarded-For: "{{ device_ip }}"
       payload: "{{ body }}"
   ```

   The call carries the WiCAN's address, so that the WiCAN integration sees it as coming
   from the WiCAN. Home Assistant accepts that only from an address it trusts, so add its
   own network address (not `127.0.0.1`) like this, and restart Home Assistant:

   ```yaml
   http:
     use_x_forwarded_for: true
     trusted_proxies:
       - 192.0.2.10   # Home Assistant's own address
   ```
2. Create an automation from the blueprint:
   - **WiCAN's Meshtastic node**: the car radio's node id (the add-on's `node` value);
   - **Report list**: an exact copy of "Report values";
   - **Report port**: the same as on the WiCAN (256);
   - **Oldest value to pass on (minutes)** (default 15): readings older than this are not
     sent to the WiCAN integration;
   - **WiCAN integration webhook** (optional): for example
     `http://192.0.2.10:8123/api/webhook/ID`, with Home Assistant's own address (not
     `127.0.0.1`) and, as ID, the end of the `url` in the WiCAN's HA webhooks settings;
   - **WiCAN's address** (optional): the address the WiCAN integration knows the WiCAN
     by;
   - **Status text** (optional): an `input_text` with "Maximum length" 255 (Settings >
     Devices & services > Helpers). It shows the last report, or why it was refused. See
     [The status text](#the-status-text).

Without the webhook you can still use the event in your own automations, for example a
template sensor that takes `trigger.event.data['values']['SOC']`.

#### The status text

After each report, the status text reads, for example:

```text
#412 25/33 values, lost 2, forward ok. No reading: CHG_RATE, CHG_TIME. Too old: TPMS_FL.
```

- `#412`: the report's number. The add-on counts up from 0 each time it starts; a
  restart is not counted as lost.
- `25/33 values`: the report carried 25 of the 33 values in your **Report list**. The 25
  include the "Too old" ones.
- `lost 2`: reports that never arrived since the count started, found from gaps in the
  numbers. Each try of a report gets a new number, so when the WiCAN sends a report
  again after getting no answer, the lost first try counts. A refused report counts as
  lost too. Clear the text to start the count again.
- `forward ok`: the WiCAN integration accepted the webhook call. Otherwise it shows the
  answer's code, or `off` without a webhook.
- `No reading`: values the WiCAN had no reading for, so the report left them out. Often
  the car does not report them right now, for example charging values while driving.
- `Too old`: values older than "Oldest value to pass on". They are in the event but not
  sent to the WiCAN integration.

A refused report shows `report refused:` and the reason instead. The text is cut at 250
characters, so a long list of names ends in `…`.

Reports you send to another node yourself (the `meshtastic.report` action with `to`) use
a number too, so they show up as lost here.

The event `wican_mesh_telemetry` also carries:
- `missing` and `too_old`: the full lists;
- `total`: the number of values in the report list;
- `lost`: reports lost just before this one (0 without a status text).

### Commands from Home Assistant

[ha/wican_meshtastic_command.yaml](ha/wican_meshtastic_command.yaml) is a script
blueprint. It sends a command as a timed command (no code needed), waits for the WiCAN's
answer, and puts the answer in an `input_text`.

1. Put Home Assistant's own Meshtastic radio in "Allowed nodes", with its public key, and
   let it exchange keys with the car's radio.
2. Create a script from the blueprint:
   - **WiCAN's Meshtastic radio**: the car's radio, as a device of the Meshtastic
     integration;
   - **WiCAN's Meshtastic node**: its node id (the add-on's `node` value);
   - **Answer** (optional): an `input_text` that gets the WiCAN's answer;
   - **Wait for the answer (seconds)** (default 60).
3. Call it with the field **Command**, for example from a button. **Send the time with it**
   is on by default. The script's entity id comes from the name you give the script, for
   example:

   ```yaml
   action: script.wican_meshtastic_command
   data:
     command: LOCK
   ```

The Meshtastic integration sends direct messages only to radios it has a device for. If
the car's radio is not one yet, let it exchange keys with Home Assistant's radio first.

## Check that it works

Open **Add-ons**. The add-on's values show how it is doing:

| Value | Meaning |
|---|---|
| `state` | `ready` when the add-on is talking to the radio. `wait_port`: no radio on USB. `handshake`: reading the radio's settings. |
| `node`, `node_fw` | the radio's node id and Meshtastic version |
| `warnings` | radio settings to fix (see [Set up the radio](#set-up-the-radio)), or errors in the add-on's settings |
| `accepted`, `refused` | commands run, and commands refused with a reason |
| `strangers`, `unproven` | messages from radios not in the list, and from listed radios without the right key |
| `reports_acked`, `reports_failed` | reports confirmed, and reports given up on |
| `pki_refused` | messages the radio refused because it has no key for the receiver |
| `send_errors` | sends that could not start (no radio, unknown receiver) |
| `sessions_lost`, `desyncs`, `dms_lost`, `faults` | trouble on the USB line or inside the add-on; they should stay at 0 or close to it |

The USB part of the page header shows **add-on meshtastic** while the add-on holds the
radio. Accepted commands and code lockouts are also in the security log (**All Settings >
Security log**).

## Troubleshooting

- **`state` stays `wait_port`:** the radio is not seen on USB. Try another cable (one that
  carries data), and look at **USB** in the page header.
- **`state` stays `handshake`:** the WiCAN sees the radio but gets no settings from it.
  Restart the radio by unplugging it.
- **A command gets no answer:**
  - `strangers` went up: the radio is not in "Allowed nodes", or its node id is wrong.
  - `unproven` went up: the public key in the list does not match, or the message was not
    encrypted to the car's radio (both radios on 2.8 or newer and knowing each other's
    keys).
  - `accepted` went up but nothing came back: the rule or the script is missing. Check
    that a script named `mesh_<WORD>` exists and that the rule `meshtastic_dispatch` is in
    Automation rules.
  - Nothing went up: the message never reached the car's radio.
- **`pki_refused` goes up:** the car's radio does not know the receiver's key, for example
  Home Assistant's radio. Let the two radios exchange keys.
- **Nothing gets through after a Meshtastic update:** the update probably erased the radio
  (see [If the radio gets a new key](#if-the-radio-gets-a-new-key)). Check its region,
  preset and channels first: with the wrong ones it hears nothing.
- **Reports do not reach Home Assistant:** check `reports_acked`, the automation's traces,
  and that the blueprint's report list is an exact copy of "Report values".
- **The add-on stopped:** the Add-ons page says why. The add-on's warnings and errors are
  in the WiCAN's log, starting with `meshtastic:`.

## Security

- Commands are accepted only from radios in "Allowed nodes", only as encrypted direct
  messages, and only when the sender's key matches the listed key.
- Commands that change something need a one-time code or the current time, and work once.
- Everything the add-on sends is encrypted to the receiver's key, or not sent at all.
- Home Assistant cannot prove a report came from the car (its Meshtastic events do not say
  whether a message was encrypted). Reports are read-only values, never commands.
- Keep Bluetooth off on the car's radio: another app connected to the radio can do
  anything the radio can.
- What a command does is decided by your scripts. A script can send CAN frames to the car,
  so write command scripts with care and keep them under "Ask for a code first".

## For script and add-on authors

The add-on's interface, for rules and scripts:

**Events**

| Event | Fields |
|---|---|
| `meshtastic.cmd` | `from` (node id), `sender` (name), `cmd` (word, capitals), `args`, `t` (time or 0), `pki` |
| `meshtastic.refused` | `from`, `sender`, `cmd`, `reason` (`unknown_cmd`, `bad_code`, `no_clock`, `future`, `format`) |

**Actions**

| Action | Fields |
|---|---|
| `meshtastic.send` | `to`: a name from "Allowed nodes", a node id such as `!a1b2c3d4`, or `last` (the last sender); `text`; `ack` (true to ask the receiver to confirm) |
| `meshtastic.report` | `to` (optional, as above; default "Send reports to"); `now` (true: send at once, ignoring the pacing) |

Actions do not wait: a send that fails counts in `send_errors` and is logged.

The report format (frame v1, little-endian): `W` (0x57), version 1, the list's hash
(CRC-16/CCITT-FALSE of "Report values" with spaces removed, 2 bytes), a sequence number (2),
the time (4), flags (1; bit 0 = the WiCAN's clock was set), then per value: its position in
the list (1), its age in minutes (1; 254 = 254 or more, 255 = unknown) and
round(value / step), as int16, or int32 for a `/4` value.
[tools/wican_mesh_frame.py](tools/wican_mesh_frame.py) decodes it.

How the add-on is built and tested: [DESIGN.md](DESIGN.md).

## Licence

GNU Affero General Public License v3, the same as the WiCAN firmware.
