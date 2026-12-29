# mesh_HELP: the list of commands. Put HELP under "Answer at once". Keep the text in step with your two command lists.
import global
if global.contains('evt_from')
  action('meshtastic.send', {'to': str(global.evt_from),
         'text': 'Commands: STATUS, REPORT, HELP, ECHO. ECHO asks for a code: send ECHO, then send back the answer or just the 6-digit code.'})
end
