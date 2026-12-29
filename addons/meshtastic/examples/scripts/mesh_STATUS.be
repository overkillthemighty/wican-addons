# mesh_STATUS: a one-line answer with a few values. Put STATUS under
# "Answer at once".
# value(name) reads any value the WiCAN has, the same names a rule uses
# (${...}). It gives nil while there is no reading yet.
import global
def answer(text)
  # run by hand (Scripts page): there is nobody to answer
  if !global.contains('evt_from') return end
  action('meshtastic.send', {'to': str(global.evt_from), 'text': text})
end

def v(name, unit)
  var x = value(name)
  if x == nil return '?' end
  return str(x) + unit
end

# Replace or add values: an AutoPID value is 'autopid.' and its name, such as
# value('autopid.SOC').
answer('Battery ' + v('battery.voltage', ' V') + ', time ' + v('time.iso', ''))
