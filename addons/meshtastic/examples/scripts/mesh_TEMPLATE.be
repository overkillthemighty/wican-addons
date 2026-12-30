# A starting point for a command that does something. Copy it, name the
# copy mesh_<WORD> (capitals, for example mesh_LIGHTS), and put the word
# under "Ask for a code first".
#
# What the script gets from the command, as globals:
#   evt_cmd     the word, in capitals          LIGHTS
#   evt_args    the words after it, or ''      on
#   evt_sender  the name in "Allowed nodes"    phone
#   evt_from    the sender's node id           !a1b2c3d4
#   evt_t       the time sent with a timed command, else 0
# If you run the script by hand from the Scripts page, these globals do not
# exist, so check them with global.contains() as below.
# This example accepts on or off after the word: change that check.
import global
def g(k)
  if global.contains(k) return str(global.(k)) end
  return ''
end
def answer(text)
  if !global.contains('evt_from') return end
  # a Meshtastic text message holds about 200 characters: keep answers short
  action('meshtastic.send', {'to': str(global.evt_from), 'text': text})
end

var word = g('evt_cmd')
var arg = g('evt_args')
if arg != 'on' && arg != 'off'
  answer(word + ': send ' + word + ' on or ' + word + ' off')
  return
end

# Do the work here: call an action (action('name', {...})), send a CAN
# frame, change a setting. Answer what happened, also when it failed.
var ok = true
answer(word + ' ' + arg + (ok ? ' done' : ' failed'))
