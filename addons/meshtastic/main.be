# meshtastic: the Meshtastic link. A Meshtastic radio on the WiCAN's USB port
# carries commands from allowed nodes (each checked by the gate in gate.be)
# and telemetry reports to them. Port of the firmware's mesh_link
# (mesh_link.c, mesh_link_events.c, mesh_link_report_send.c,
# mesh_link_node.c; volt-build meatpi-components 948d020), 2026-12-27.
# See DESIGN.md.
#
# Differences from the C:
# - the quiet gap that resyncs the stream comes from the serial port
#   (idle_ms 500, measured in the USB RX task as the bytes arrive), not from
#   a task that polls; a lost byte (info.dropped) breaks alignment as the
#   C's full queue did;
# - one 1 s timer does the task loop's checks (handshake retry, lost
#   session, heartbeat, report retries, clock steps);
# - no /api/mesh: the counters are values (${meshtastic.accepted}, ...) and a
#   sender's key for pinning is a log line, once a minute per sender;
# - actions are fire and forget: a send that fails counts in send_errors and
#   is logged, the rule's log no longer sees it;
# - accepted commands and lockouts go to the security log (audit()).
# - want_config waits for the first quiet gap after the port opens (the C
#   sends it at once and loses the first reply to the unsynced stream);
# - held DMs are voided by a new handshake (a node reboot), not run later;
# - every callback catches errors (counted in faults), so a bug does not
#   restart the add-on and clear the gate's lockouts and seen ring.

# The modules, in dependency order. These assignments also declare the
# globals before the module files are compiled (gate.be uses ml_chal,
# cfg.be uses ml_gate, ml_pki and ml_report).
ml_stream = load("stream.be")
ml_proto = load("proto.be")
ml_nodecfg = load("nodecfg.be")
ml_chal = load("chal.be")
ml_gate = load("gate.be")
ml_pki = load("pki.be")
ml_report = load("report.be")
ml_cfg = load("cfg.be")
ml_rx = load("rx.be")

class ml_session
    static HS_RETRY_US = 10000000      # a handshake without config_complete
    static LOST_BYTES = 1024           # node log text while ready: it rebooted
    static SILENT_US = 900000000       # 15 min with no frame: session lost
    static STEP_S = 5                  # a wall-clock jump bigger than this
    static PENDING_MAX = 4             # DMs held until a confirmed gap
    static ACTIVE_FRESH_S = 300        # report_active older than this: idle
    static KEY_LOG_US = 60000000       # a sender's key: one line a minute
    static AGE_UNKNOWN = 0xFFFFFFFF
    # Collect garbage ourselves at 70 % of the 320 KB cap. Berry's own
    # collection waits for twice the live memory, past the cap; a collection
    # forced by a refused block (firmware 1915) runs no destructors, so the
    # buffers of dead bytes() leak until the add-on runs out of memory.
    static GC_AT = 229376

    var c                              # ml_cfg.parse()
    var gcfg                           # ml_gate.cfg() built from c
    var port                           # the open serial port, or nil
    var st                             # "off" "wait_port" "handshake" "ready"
    var s                              # ml_stream.state()
    var auth                           # ml_gate.state()
    var work                           # ml_nodecfg.state(), this handshake's
    var sent                           # ml_pki.sent(): PKI-only sends
    var pwarn                          # ml_pki.warn()
    var my_node, last_sender
    var hs_at, last_tx, last_frame, disc_at_frame, wall_off
    var pending, gap_done
    var want_at_gap                    # want_config waits for the line to go quiet
    var fault_log                      # when the last internal error was logged
    var n                             # counters (the values)
    var pend                           # the report waiting for its ACK, or nil
    var rep_seq, last_report
    var key_log                        # from -> when its key was last logged
    var shown                          # value name -> what readers have
    var open_err                       # why the last serial.open() failed
    var inq, inq_bytes                 # received, not decoded yet (drain())
    var draining                       # the drain timer is set

    def init(c)
        self.c = c
        var g = ml_gate.cfg()
        g.require_pki = c["auth"]["require_pki"]
        g.window_s = c["auth"]["window_s"]
        g.open_cmds = c["auth"]["open_cmds"]
        g.commands = c["auth"]["commands"]
        for a: c["auth"]["allow"]
            g.allow.push(ml_gate.sender(a["name"], a["node"], a["key"]))
        end
        self.gcfg = g
        self.st = "off"
        self.s = ml_stream.state()
        self.auth = ml_gate.state()
        self.work = ml_nodecfg.state()
        self.sent = ml_pki.sent()
        self.pwarn = ml_pki.warn()
        self.my_node = 0
        self.last_sender = 0
        self.hs_at = 0
        self.last_tx = 0
        self.last_frame = 0
        self.disc_at_frame = 0
        self.wall_off = 0
        self.pending = []
        self.gap_done = false
        self.want_at_gap = false
        self.fault_log = 0
        self.n = {"accepted": 0, "refused": 0, "strangers": 0, "unproven": 0,
                  "reports_acked": 0, "reports_failed": 0, "report_retries": 0,
                  "pki_refused": 0, "sessions_lost": 0, "decode_errors": 0,
                  "send_errors": 0, "dms_voided": 0, "dms_dropped": 0,
                  "reports_skipped": 0, "faults": 0}
        self.pend = nil
        self.rep_seq = 0
        self.last_report = 0
        self.key_log = {}
        self.shown = {}
        self.inq = []
        self.inq_bytes = 0
        self.draining = false
    end

    static def now_us() return millis() * 1000 end

    static def tidy()
        import gc
        if gc.allocated() > ml_session.GC_AT gc.collect() end
    end

    # ---- TX

    def write(b)
        if b == nil || self.port == nil return false end
        var w = self.port.write(b)
        if w == nil || w != size(b) return false end
        self.last_tx = ml_session.now_us()
        return true
    end

    # one packet to `to`; its id, or nil when not sent
    def send_payload(to, portnum, payload, want_ack)
        if self.st != "ready" return nil end
        var id = (random_u32() & 0x7FFFFFFF) | 1
        var pk = ml_pki.pki_for(self.gcfg, to)        # PKI-only unicast
        var tx = {"to": to, "id": id, "channel": 0, "want_ack": want_ack,
                  "hop_limit": self.c["hop_limit"], "portnum": portnum,
                  "payload": payload, "pki": pk[0], "pubkey": pk[1]}
        var f = ml_proto.frame_packet(tx)
        if pk[0]                                      # before the write: the NAK is fast
            ml_pki.sent_note(self.sent, id, to, ml_session.now_us())
        end
        if self.write(f) return id end
        ml_pki.sent_drop(self.sent, id)
        self.n["send_errors"] += 1
        return nil
    end

    def send_text(to, text, want_ack)
        var b = bytes().fromstring(text)
        var k = ml_proto.utf8_cut(b)
        return self.send_payload(to, ml_proto.ML_PORT_TEXT, k < size(b) ? b[0 .. k - 1] : b,
                                 want_ack)
    end

    # "last", a node id, or an allowed sender's name -> node, or nil
    def resolve_to(t)
        if t == nil || t == "" return nil end
        if t == "last" return self.last_sender != 0 ? self.last_sender : nil end
        var node = ml_gate.parse_node(t)
        if node != nil return node end
        for a: self.gcfg.allow
            if a.name == t return a.node end
        end
        return nil
    end

    # at_gap: send want_config at the next quiet gap, not now. Right after the
    # port opens the line is not yet quiet (the gap clock starts at the open),
    # so a reply sent at once would come with no gap and be discarded unsynced
    def start_handshake(at_gap)
        self.st = "handshake"
        self.hs_at = ml_session.now_us()
        self.last_frame = self.hs_at
        self.disc_at_frame = self.s.discarded
        ml_nodecfg.ml_nodecfg_init(self.work)
        # held DMs belong to the old session: void them
        self.n["dms_voided"] += size(self.pending)
        self.pending = []
        self.want_at_gap = at_gap == true
        if !self.want_at_gap
            self.write(ml_proto.frame_want_config(ml_proto.ML_WANT_NO_NODES))
        end
    end

    # an error in our own code: count it and resync, keep the gate's state
    # (lockouts, seen ring) rather than lose it in a restart. Only the error's
    # type is logged, never its message, which could carry received text
    def fault(where, e)
        self.n["faults"] += 1
        self.pending = []
        self.inq = []                      # what is left could fault again
        self.inq_bytes = 0
        self.gap_done = false              # bytes went by: the next gap counts
        ml_stream.lost(self.s)
        var now = ml_session.now_us()
        if self.fault_log == 0 || now - self.fault_log >= ml_session.KEY_LOG_US
            self.fault_log = now           # one line a minute, not one per frame
            log("warning: internal error in " + where + " (" + str(e) + ")")
        end
    end

    # ---- RX

    # a key line for pinning: a DM from someone not allowed, or not with the pin
    def log_key(p)
        if !p["pki"] || p["pubkey"] == nil return end
        var now = ml_session.now_us()
        var at = self.key_log.find(p["from"])
        if at != nil && now - at < ml_session.KEY_LOG_US return end
        if at == nil && size(self.key_log) >= 8 self.key_log = {} end
        self.key_log[p["from"]] = now
        import string
        log("DM from " + ml_gate.node_str(p["from"]) + " key " +
            string.tolower(p["pubkey"].tohex()))
    end

    def on_dm(p)
        var now = ml_session.now_us()
        # boot_epoch current before every check, as the C's loop has it: not
        # only at the 1 s tick, or a command captured before a reboot could
        # pass in the second after the clock becomes valid or steps
        self.track_clock(now)
        var ck = clock()
        var r = ml_gate.check(self.gcfg, self.auth, p, self.my_node, ck["epoch"],
                              ck["valid"], now, random_u32)
        var v = r[0]
        var cmd = r[1]
        if v == "ignore" return end
        var from = ml_gate.node_str(p["from"])
        if v == "stranger"
            self.n["strangers"] += 1
            self.log_key(p)
            return
        end
        # not PKI or not the pinned key: the sender is not proven (anyone can
        # put an allowed `from` on a channel packet): no reply, no event
        if v == "not_pki" || v == "key"
            self.n["unproven"] += 1
            self.log_key(p)
            return
        end
        var sender = self.gcfg.allow[cmd.sender].name
        if v == "accept"
            self.n["accepted"] += 1
            self.last_sender = p["from"]
            log(cmd.cmd + " from " + sender + " (" + from + ")")
            emit("cmd", {"from": from, "sender": sender, "cmd": cmd.cmd, "args": cmd.args,
                         "t": cmd.t, "pki": p["pki"]})
            audit("cmd", sender + " " + cmd.cmd)
            return
        end
        if v == "chal_limit" || v == "locked" return end     # silent
        if v == "lock_notice"
            audit("lockout", sender)
        elif v != "challenge"
            self.n["refused"] += 1
            var word = ml_gate.verdict_word(v)
            log("warning: " + (size(cmd.cmd) > 0 ? cmd.cmd : "?") + " from " + sender +
                " refused: " + word)
            emit("refused", {"from": from, "sender": sender, "cmd": cmd.cmd,
                             "reason": word})
        end
        var reply = ml_gate.reply_text(v, self.c["reply_refusals"], cmd, 96)
        if reply != nil self.send_text(p["from"], reply, false) end
    end

    def hold(body, epoch)
        if size(self.pending) >= ml_session.PENDING_MAX
            self.n["dms_dropped"] += 1
            return
        end
        self.pending.push([body, epoch])
    end

    # at a quiet gap, BEFORE ml_stream.gap(): run the held DMs whose alignment
    # held to the end of the burst; void the rest
    def release_held()
        var held = self.pending
        self.pending = []
        for h: held
            var fr = ml_stream.confirm(self.s, h[1]) ? ml_proto.decode(h[0]) : nil
            if fr == nil || fr["kind"] != "packet"
                self.n["dms_voided"] += 1
            else
                self.on_dm(fr["pkt"])
            end
        end
    end

    def on_frame(body, epoch)
        var fr = ml_proto.decode(body)
        if fr == nil
            self.n["decode_errors"] += 1
            ml_stream.lost(self.s)             # a bad frame = bad alignment
            return
        end
        self.last_frame = ml_session.now_us()
        self.disc_at_frame = self.s.discarded
        if self.st == "handshake"
            ml_nodecfg.feed(self.work, body)   # config, modules, firmware
        end
        var k = fr["kind"]
        var p = fr["pkt"]
        if k == "my_info"
            if self.st == "handshake" self.my_node = fr["value"] end
        elif k == "config_complete"
            if fr["value"] == ml_proto.ML_WANT_NO_NODES && self.st == "handshake"
                self.st = "ready"
                log("node " + ml_gate.node_str(self.my_node) + " ready")
                log(ml_nodecfg.ready_line(self.work))
            end
        elif k == "rebooted"
            log("node rebooted: new session")
            self.start_handshake()
        elif k == "packet"
            # the ACK / NAK of a packet we sent (an unconfirmed frame here can at
            # worst fake one ACK: a missed retry, never a command)
            if self.my_node != 0 && p["to"] == self.my_node && p["decoded"] &&
               p["portnum"] == ml_proto.ML_PORT_ROUTING && p["request_id"] != 0
                var re = ml_proto.routing_error(p["payload"])
                if re[0]
                    self.routing_seen(p["from"], p["request_id"], re[1], p["transport"])
                end
            end
            # only a ready session's DMs reach the gate, after the gap confirms them
            if self.st == "ready" && self.my_node != 0 && p["to"] == self.my_node &&
               p["portnum"] == ml_proto.ML_PORT_TEXT
                self.hold(body, epoch)
            end
        end
    end

    # ---- the port

    def open_port()
        if self.port != nil return end
        var p = serial.open({"idle_ms": ml_stream.ML_GAP_MS})
        if p == nil
            var why = serial.error()
            if why != "no_device" && why != self.open_err
                log("warning: the USB serial port: " + str(why))
            end
            self.open_err = why
            return
        end
        self.port = p
        self.open_err = nil
        self.gap_done = false              # a gap before this port says nothing
        self.inq = []                      # nothing from another port
        self.inq_bytes = 0
        p.on_data(def (d, i)
            try ml_rx.on_data(self, d, i) except .. as e self.fault("on_data", e) end
        end)
        p.on_close(def (why)
            self.port = nil
            self.inq = []                  # its bytes are not decoded
            self.inq_bytes = 0
            self.st = "wait_port"
            self.gap_done = false
            self.want_at_gap = false
            ml_stream.lost(self.s)         # held DMs fail confirm() at the next gap
        end)
        self.start_handshake(true)
    end

    # ---- reports

    # a value for the report: [value, age_s] or nil. A bare name is a car
    # value (autopid.<name> on the device; the C read autopid directly) and
    # its age unknown if autopid has none. A name with a dot is that
    # source's value, age 0 when the source keeps no age, as in the C.
    def get_value(name)
        import string
        var dotted = string.find(name, ".") >= 0
        var full = dotted ? name : "autopid." + name
        var v = value(full)
        if type(v) != "int" && type(v) != "real" return nil end
        var a = value_age(full)
        if a == nil a = dotted ? 0 : ml_session.AGE_UNKNOWN end
        return [v, a]
    end

    def car_active()
        var name = self.c["report_active"]
        if name == "" return true end
        var g = self.get_value(name)
        if g == nil || g[1] > ml_session.ACTIVE_FRESH_S  return false  end
        var v = real(g[0])
        var x = self.c["report_on_value"]
        var t = self.c["report_on_test"]
        var same = (v - x < 1e-6) && (x - v < 1e-6)
        if t == "above"       return v > x        end
        if t == "at_most"     return v <= x       end
        if t == "equals"      return same         end
        if t == "not_equals"  return !same        end
        return false                               # "off": a bad setting
    end

    def send_report_frame(node)
        var seq = self.rep_seq
        self.rep_seq = (self.rep_seq + 1) & 0xFFFF
        var ck = clock()
        var b = ml_report.ml_rep_build(self.c["rep"], seq, ck["epoch"], ck["valid"] ? 1 : 0,
                                       def (nm) return self.get_value(nm) end)
        return size(b) > 0 ? self.send_payload(node, self.c["report_port"], b, true) : nil
    end

    def report_send(to)
        var rep = self.c["rep"]
        if rep == nil || rep["n"] == 0
            log("warning: meshtastic.report: no report list (the report setting)")
            return
        end
        var node = self.resolve_to(to != nil && to != "" ? to : self.c["report_to"])
        if node == nil
            log("warning: meshtastic.report: no destination (report_to, or to)")
            self.n["send_errors"] += 1
            return
        end
        var id = self.send_report_frame(node)
        var now = ml_session.now_us()
        self.last_report = now
        if id != nil                                   # supersedes a pending one
            self.pend = {"id": id, "dest": node, "sent_us": now,
                         "retries_left": self.c["report_retries"]}
        end
    end

    def report_scheduled(to)
        var idle = self.c["report_idle_s"]
        if idle > 0 && self.last_report != 0 && !self.car_active() &&
           ml_session.now_us() - self.last_report < idle * 1000000
            self.n["reports_skipped"] += 1             # idle and not due yet
            return
        end
        self.report_send(to)
    end

    def report_tick(now)
        var p = self.pend
        if p == nil || now - p["sent_us"] < self.c["report_ack_s"] * 1000000 return end
        var id = p["retries_left"] > 0 ? self.send_report_frame(p["dest"]) : nil
        if id == nil
            self.n["reports_failed"] += 1
            self.pend = nil
        else
            self.n["report_retries"] += 1              # fresh data, new id
            p["retries_left"] -= 1
            p["id"] = id
            p["sent_us"] = now
        end
    end

    def routing_seen(from, request_id, error, transport)
        var p = self.pend
        # a refusal that claims to come from our own node is the node refusing
        # a PKI-only send of ours, or a forgery: it passes refusal_accept() or
        # it is dropped (never a NAK, never counted)
        if !ml_pki.is_refusal(error) || self.my_node == 0 || from != self.my_node
            if p != nil && request_id == p["id"]
                if error == 0 && from == p["dest"]
                    self.n["reports_acked"] += 1       # the destination's own ACK
                    self.pend = nil
                elif error != 0
                    p["sent_us"] = 0                   # a NAK: retry at the next tick
                end
            end
            return
        end
        var now = ml_session.now_us()
        var to = ml_pki.refusal_accept(self.sent, self.my_node, from, request_id, error,
                                       transport, now)
        if to == nil return end
        self.n["pki_refused"] += 1
        if p != nil && request_id == p["id"]           # ends it: no retry storm
            self.n["reports_failed"] += 1
            self.pend = nil
        end
        var w = ml_pki.warn_due(self.pwarn, now)
        if w[0]
            log("warning: node refused a PKI-only send to " + ml_gate.node_str(to) +
                " (routing error " + str(error) + "): it has no matching key for it (" +
                str(w[1]) + " more since the last note)")
        end
    end

    # ---- the 1 s tick

    # boot_epoch = the first valid clock, moved to "now" by every later clock
    # step, so a command captured before a reboot cannot pass
    def track_clock(now)
        var ck = clock()
        if !ck["valid"] return end
        var wall = ck["epoch"]
        var off = wall - now / 1000000
        if self.auth.boot_epoch == 0
            self.auth.boot_epoch = wall
        elif off - self.wall_off > ml_session.STEP_S || self.wall_off - off > ml_session.STEP_S
            self.auth.boot_epoch = wall
            log("clock stepped: commands older than now refused")
        end
        self.wall_off = off
    end

    def show(name, v)
        if self.shown.find(name) != v
            self.shown[name] = v
            set_value(name, v)
        end
    end

    def tick()
        ml_session.tidy()
        var now = ml_session.now_us()
        self.track_clock(now)
        self.report_tick(now)
        if self.port == nil
            self.st = "wait_port"
            self.open_port()                   # a device we may open, after a failure
        elif self.st == "handshake" && now - self.hs_at > ml_session.HS_RETRY_US
            self.start_handshake()
        elif self.st == "ready" &&
             (self.s.discarded - self.disc_at_frame > ml_session.LOST_BYTES ||
              now - self.last_frame > ml_session.SILENT_US)
            self.n["sessions_lost"] += 1
            log("node session lost (" + (now - self.last_frame > ml_session.SILENT_US ?
                "silent" : "text log on the port") + "): new handshake")
            self.start_handshake()
        elif self.st == "ready" && now - self.last_tx > self.c["heartbeat_s"] * 1000000
            self.write(ml_proto.frame_heartbeat())
        end
        self.publish()
    end

    def publish()
        var ready = self.st == "ready"
        if self.shown.find("_ready") != ready
            self.shown["_ready"] = ready
            set_status("meshtastic", ready)
        end
        # a bad allowN entry only drops that sender: the session still runs, so
        # state stays the session's, and warnings tells of the settings errors
        self.show("state", self.st)
        if self.my_node != 0 self.show("node", ml_gate.node_str(self.my_node)) end
        var nerr = size(self.c["errors"])
        if nerr > 0
            self.show("warnings", "settings: " + str(nerr) + " error(s), see the log")
        elif ready
            self.show("warnings", ml_nodecfg.list(ml_nodecfg.warnings(self.work), 48)["text"])
        end
        if ready self.show("node_fw", self.work.fw) end
        # the firmware allows 16 values: decode errors count in desyncs (a bad
        # frame breaks alignment), report retries and skips are not shown
        for k: ["accepted", "refused", "strangers", "unproven", "reports_acked",
                "reports_failed", "pki_refused", "sessions_lost", "send_errors", "faults"]
            self.show(k, self.n[k])
        end
        self.show("desyncs", self.s.desyncs)
        self.show("dms_lost", self.n["dms_voided"] + self.n["dms_dropped"])
    end

    # ---- start

    def start()
        for e: self.c["errors"]
            log("warning: settings: " + e)
        end
        if !self.c["enabled"]
            log("disabled by settings (enabled is off)")
            self.publish()
            return
        end
        for a: self.gcfg.allow
            # cfg.be refuses an entry with no key while require_pki is on, so this
            # is require_pki off: the gate then takes channel packets, and anyone
            # can put this node number on one
            if !a.key_set
                log("warning: allow '" + a.name + "' has no key and require_pki is off: " +
                    "anyone on the channel can send commands as " +
                    ml_gate.node_str(a.node) + ". Add its key (the 'DM from ... key' " +
                    "log line shows it)")
            end
        end
        log("started (" + str(size(self.gcfg.allow)) + " allowed sender(s), PKI " +
            (self.gcfg.require_pki ? "required" : "optional") + ", window " +
            str(self.gcfg.window_s) + " s)")
        self.st = "wait_port"
        on_action("send", def (a)
            try self.act_send(a) except .. as e self.fault("send", e) end
        end)
        on_action("report", def (a)
            # now: true = a person asked (a REPORT command): send at once, as
            # the C mesh_report() binding did; else the paced, scheduled path
            try
                if a.find("now") == true self.report_send(a.find("to"))
                else self.report_scheduled(a.find("to")) end
            except .. as e self.fault("report", e) end
        end)
        serial.on_attach(def (i)
            try self.open_port() except .. as e self.fault("attach", e) end
        end)
        self.open_port()
        every(1000, def ()
            try self.tick() except .. as e self.fault("tick", e) end
        end)
        self.publish()
    end

    def act_send(a)
        var to = a.find("to")
        var text = a.find("text")
        var ack = a.find("ack")
        if type(text) != "string" || text == ""
            log("warning: meshtastic.send: no text")
            self.n["send_errors"] += 1
            return
        end
        var node = self.resolve_to(type(to) == "string" ? to : nil)
        if node == nil
            log("warning: meshtastic.send: unknown destination " + str(to))
            self.n["send_errors"] += 1
            return
        end
        if self.send_text(node, text, ack == true || ack == "true") == nil
            log("warning: meshtastic.send to " + str(to) + " not sent (" + self.st + ")")
        end
    end
end

ml_main = ml_session(ml_cfg.parse(settings()))
ml_main.start()
