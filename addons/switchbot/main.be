# switchbot: reads SwitchBot thermometers (Meter, Meter Plus, Indoor/Outdoor,
# Meter Pro) from their Bluetooth advertisements, with a passive scan; no
# connection, nothing sent to them.
#
# The thermometers are a list (0.3.0): settings dev1..dev16, each "NAME" or
# "NAME aa:bb:cc:dd:ee:ff". A row without an address takes the next new
# thermometer heard. Each reading goes into the car-value table as
# <NAME>_TEMP (C), <NAME>_HUM (%) and <NAME>_BATT (%), each switched by its
# own setting (send_temp, send_hum, send_batt), so Home Assistant and MQTT get
# it like any other value. A value expires 15 minutes after the last reading
# (a thermometer out of range goes unavailable) and is removed when the
# add-on stops. Its own values: scanning, devices (thermometers heard) and
# last (the latest reading as text).
#
# The format (as pySwitchBot reads it): manufacturer data of company 2409
# (0x0969): the 6-byte device address, then at offsets 8..10 after the company
# id: byte 0 bits 3..0 tenths of a degree, byte 1 bit 7 set = above zero and
# bits 6..0 whole degrees C, byte 2 bits 6..0 humidity. Service data FD3D:
# byte 0 the model, byte 2 bits 6..0 battery, and the same 3 bytes at 3..5.
import string

var COMPANY = 2409
var TTL_S = 900
var ROWS = 16
var rows = []                           # [{name, addr, seen}], addr "" = free
var sends = {"temp": true, "hum": true, "batt": true}

def norm(a) return string.tolower(a) end

def trim(s)
  while size(s) > 0 && (s[0] == " " || s[0] == "\t") s = s[1 ..] end
  while size(s) > 0 && (s[size(s) - 1] == " " || s[size(s) - 1] == "\t")
    s = s[0 .. size(s) - 2]
  end
  return s
end

# a name for the car-value table: A-Z, 0-9 and _ only, upper case; "" = none
def clean_name(n)
  var u = string.toupper(n)
  var out = ""
  for k: 0 .. size(u) - 1
    var c = u[k]
    if (c >= "A" && c <= "Z") || (c >= "0" && c <= "9") || c == "_" out += c end
  end
  return out
end

# "NAME [address]" (trimmed) -> [name, address]
def split_row(s)
  var sp = string.find(s, " ")
  if sp < 0 return [s, ""] end
  return [s[0 .. sp - 1], trim(s[sp + 1 ..])]
end

def load_rows()
  var cfg = settings()
  rows = []
  sends["temp"] = cfg["send_temp"]
  sends["hum"] = cfg["send_hum"]
  sends["batt"] = cfg["send_batt"]
  for i: 1 .. ROWS
    var s = cfg["dev" + str(i)]
    if s == nil continue end
    s = trim(s)
    if s == "" continue end
    var p = split_row(s)
    var n = clean_name(p[0])
    var a = norm(p[1])
    var dup = (n == "")
    for r: rows
      if r["name"] == n || (a != "" && r["addr"] == a) dup = true end
    end
    if dup
      log(string.format("switchbot: row %d left out (no name, or a name or address twice)", i))
      continue
    end
    rows.push({"name": n, "addr": a, "seen": 0})
  end
end

def send(r, th, batt)
  var n = r["name"]
  if sends["temp"] publish(n + "_TEMP", th[0], "°C", TTL_S) end
  if sends["hum"] publish(n + "_HUM", th[1], "%", TTL_S) end
  if sends["batt"] && batt != nil publish(n + "_BATT", batt, "%", TTL_S) end
end

# the 3 bytes of temperature and humidity -> [temp C, humidity] or nil
def decode_th(b, at)
  if size(b) < at + 3 return nil end
  var t = (b[at + 1] & 0x7F) + (b[at] & 0x0F) / 10.0
  if (b[at + 1] & 0x80) == 0 t = -t end
  var h = b[at + 2] & 0x7F
  if t == 0 && h == 0 return nil end
  return [t, h]
end

def row_of(addr)
  for r: rows
    if r["addr"] == addr return r end
  end
  for r: rows
    if r["addr"] == ""
      r["addr"] = addr
      log(string.format("switchbot: %s is ..%s", r["name"], addr[12 ..]))
      return r
    end
  end
  return nil
end

def heard()
  var c = 0
  for r: rows
    if r["seen"] > 0 c += 1 end
  end
  return c
end

def on_adv(a)
  var th = nil
  var batt = nil
  var m = a["mfg"]                      # the company id included
  if m != nil th = decode_th(m, 10) end
  var sd = a["svc"].find("FD3D")
  if sd != nil && size(sd) >= 3
    batt = sd[2] & 0x7F
    if th == nil th = decode_th(sd, 3) end
  end
  if th == nil return end
  var r = row_of(norm(a["addr"]))
  if r == nil return end
  r["seen"] += 1
  set_value("devices", heard())
  set_value("last", string.format("%s %.1f C %d %%", r["name"], th[0], th[1]))
  send(r, th, batt)
end

def start()
  return ble.scan({"mfg": COMPANY, "max_rate": settings()["max_rate"]}, on_adv)
end

def on_state(s)
  set_value("scanning", s["scanning"])
  if s["enabled"] && !s["scanning"] start() end
end

def minute()
  var line = "switchbot: reports"
  for r: rows
    var part = string.format(" %s %d", r["name"], r["seen"])
    if size(line) + size(part) > 110 line += " ..." break end
    line += part
  end
  log(line)
end

# for the tests (harness.call)
def counts()
  var o = []
  for r: rows o.push(r["seen"]) end
  return o
end
def slot_list()
  var o = []
  for r: rows o.push(r["addr"]) end
  return o
end
def name_list()
  var o = []
  for r: rows o.push(r["name"]) end
  return o
end

load_rows()
set_value("devices", 0)
ble.on_state(on_state)
if ble.state()["enabled"] start() end
every(300000, minute)
