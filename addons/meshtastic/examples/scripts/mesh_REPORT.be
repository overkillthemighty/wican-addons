# mesh_REPORT: send one report now, to "Send reports to". Put REPORT under
# "Answer at once".
# now: true sends at once, even while the car is off and "at most one
# report every" has not passed yet.
import global
def answer(text)
  if !global.contains('evt_from') return end
  action('meshtastic.send', {'to': str(global.evt_from), 'text': text})
end

if action('meshtastic.report', {'now': true})
  answer('REPORT on its way')
else
  answer('REPORT failed: the Meshtastic add-on is not running')
end
