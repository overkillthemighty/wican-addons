# mesh_ECHO: answers with what it received, to test the whole path, codes
# included. Put ECHO under "Ask for a code first": send "ECHO hello", the
# WiCAN answers "ECHO hello 123456", send that back (or just the code).
import global
def g(k)
  if global.contains(k) return str(global.(k)) end
  return ''
end
if global.contains('evt_from')
  action('meshtastic.send', {'to': g('evt_from'),
         'text': 'ECHO ok: ' + g('evt_args') + ' (from ' + g('evt_sender') + ')'})
end
