# meshtastic: the command gate, who may command the device over the mesh and when (pure).
# Ported from mesh_link_auth.c / mesh_link_auth.h (volt-build meatpi-components 948d020),
# 2026-12-27.
#
# A text DM becomes a command only if: it is a decoded text DM to our node; its sender is
# on the allow-list; it came PKI-encrypted (and with the pinned key when the sender has
# one); it parses as `WORD [args...] [epoch]`; and WORD is an open command, or carries an
# epoch inside the window, or goes through a challenge code (ml_chal). The order of the
# checks and every number are the C's; see mesh_link_auth.h.
#
# Needs the global ml_chal (chal.be) loaded first.
# check() returns [verdict, cmd]: verdict is the C enum name without ML_V_ in lower case
# ("accept", "chal_limit", "lock_notice", ...); verdict_word() gives ml_verdict_word()'s.
# Text parsing is byte-wise in the C locale, as in the C (no UTF-8 awareness).

var ml_gate = (def ()
    import string
    var m = module("ml_gate")

    m.ALLOW_MAX = 4
    m.SEEN_MAX = 16
    m.WORD_MAX = 16                          # incl. the C's NUL: a word holds 15 bytes
    m.ARGS_MAX = 48                          # incl. the C's NUL: args hold 47 bytes
    m.TEXT_MAX = 200                         # ML_TEXT_MAX
    m.PORT_TEXT = 1                          # ML_PORT_TEXT
    m.NODE_BCAST = 0xFFFFFFFF
    m.EPOCH_MIN_DIGITS = 9                   # an epoch, not a small argument

    var U32 = 0xFFFFFFFF

    # ml_sender_t; key is 32 bytes or nil (the C's zero array)
    class ml_sender_t
        var name, node, key, key_set
        def init(name, node, key)
            self.name = (name != nil) ? name : ""
            self.node = (node != nil) ? node : 0
            self.key = key
            self.key_set = key != nil
        end
    end

    # ml_auth_cfg_t. n_allow nil = size(allow); either way at most ALLOW_MAX
    class ml_auth_cfg_t
        var allow, n_allow, require_pki, window_s, open_cmds, commands
        def init()
            self.allow = []
            self.n_allow = nil
            self.require_pki = false
            self.window_s = 0
            self.open_cmds = ""
            self.commands = ""
        end
    end

    class ml_seen_t
        var from, id
        def init() self.from = 0 self.id = 0 end
    end

    # ml_auth_state_t: init() is ml_auth_state_init()'s memset
    class ml_auth_state_t
        var seen, seen_next, last_t, boot_epoch, chal
        def init()
            self.seen = []
            for i: 0 .. 15 self.seen.push(ml_seen_t()) end
            self.seen_next = 0
            self.last_t = [0, 0, 0, 0]
            self.boot_epoch = 0
            self.chal = []
            for i: 0 .. 3 self.chal.push(ml_chal.state()) end
        end
    end

    # ml_cmd_t
    class ml_cmd_t
        var cmd, args, t, sender, code
        def init()
            self.cmd = ""
            self.args = ""
            self.t = 0
            self.sender = -1
            self.code = 0
        end
    end

    m.sender = def (name, node, key) return ml_sender_t(name, node, key) end
    m.cfg = def () return ml_auth_cfg_t() end
    m.state = def () return ml_auth_state_t() end
    m.cmd = def () return ml_cmd_t() end
    m.state_init = def (st) st.init() end

    def n_allow(cfg)
        var n = size(cfg.allow)
        if cfg.n_allow != nil && cfg.n_allow < n n = cfg.n_allow end
        if n > m.ALLOW_MAX n = m.ALLOW_MAX end
        return n
    end
    m.n_allow = n_allow

    var WORDS = {
        "accept": "ok", "ignore": "ignored", "stranger": "stranger",
        "not_pki": "not_pki", "key": "wrong_key", "format": "format",
        "unknown_cmd": "unknown_cmd", "no_clock": "no_clock", "stale": "stale",
        "future": "future", "before_boot": "before_boot", "replay": "replay",
        "challenge": "challenge", "chal_limit": "rate_limited", "bad_code": "bad_code",
        "locked": "locked", "lock_notice": "locked"
    }

    def verdict_word(v)
        var w = WORDS.find(v)
        return (w != nil) ? w : "?"
    end
    m.verdict_word = verdict_word

    # what a person on a phone reads in a refusal
    def reason_plain(v)
        if v == "format" return "could not read the command" end
        if v == "unknown_cmd" return "no such command" end
        if v == "no_clock" return "no clock yet, send just the word for a code" end
        if v == "future" return "your clock is ahead, send just the word for a code" end
        if v == "bad_code" return "wrong or old code, send the word for a new code" end
        return verdict_word(v)
    end

    # the DM text for a verdict, or nil = send nothing. cap (optional) is the C buffer
    # size: the text is cut to cap - 1 bytes as snprintf does.
    m.reply_text = def (v, reply_refusals, c, cap)
        var s
        if v == "challenge"
            s = string.format("%s%s%s %06d", c.cmd, size(c.args) ? " " : "", c.args,
                              c.code & U32)
        elif v == "lock_notice"
            s = string.format("too many wrong codes: codes are locked for %d min, wait "
                              "and then send the command word again", c.code & U32)
        elif !reply_refusals || v == "stale" || v == "replay" || v == "before_boot" ||
             v == "chal_limit" || v == "locked"
            # a rebroadcast of a captured genuine packet must not make the car transmit
            return nil
        else
            s = (size(c.cmd) ? c.cmd : "?") + " refused: " + reason_plain(v)
        end
        if cap != nil
            if cap <= 0 return "" end
            if size(s) > cap - 1 s = (cap > 1) ? s[0 .. cap - 2] : "" end
        end
        return s
    end

    m.node_str = def (node) return string.format("!%08x", node & U32) end

    def isdigit(c) return c >= 0x30 && c <= 0x39 end
    def isxdigit(c)
        return isdigit(c) || (c >= 0x41 && c <= 0x46) || (c >= 0x61 && c <= 0x66)
    end
    def isalnum(c)
        return isdigit(c) || (c >= 0x41 && c <= 0x5A) || (c >= 0x61 && c <= 0x7A)
    end
    def isspace(c) return c == 0x20 || (c >= 0x09 && c <= 0x0D) end
    def toupper(c) return (c >= 0x61 && c <= 0x7A) ? c - 32 : c end

    def hexval(c)
        if isdigit(c) return c - 0x30 end
        if c >= 0x41 && c <= 0x46 return c - 0x41 + 10 end
        if c >= 0x61 && c <= 0x66 return c - 0x61 + 10 end
        return -1
    end

    # "!1a2b3c9c" or "439041180" -> node number, nil = not a node id
    m.parse_node = def (s)
        if type(s) != "string" return nil end
        if size(s) == 0 return nil end
        var b = bytes().fromstring(s)
        var v = 0
        if b[0] == 0x21                      # '!'
            var n = size(b) - 1
            if n == 0 || n > 8 return nil end
            for i: 1 .. n
                if !isxdigit(b[i]) return nil end
                v = (v << 4) | hexval(b[i])
            end
        else
            if size(b) > 10 return nil end
            for i: 0 .. size(b) - 1
                if !isdigit(b[i]) return nil end
                v = v * 10 + (b[i] - 0x30)
            end
            if v > 0xFFFFFFFF return nil end
        end
        # 0 and broadcast are not senders or destinations of a DM
        if v == 0 || v == m.NODE_BCAST return nil end
        return v
    end

    def b64val(c)
        if c >= 0x41 && c <= 0x5A return c - 0x41 end
        if c >= 0x61 && c <= 0x7A return c - 0x61 + 26 end
        if isdigit(c) return c - 0x30 + 52 end
        if c == 0x2B || c == 0x2D return 62 end    # '+' '-'
        if c == 0x2F || c == 0x5F return 63 end    # '/' '_'
        return -1
    end

    # the Meshtastic app's form: 43 characters and one '=' (or none)
    def parse_key_b64(b, at, n)
        if n == 44 && b[at + 43] == 0x3D n = 43 end
        if n != 43 return nil end
        var out = bytes()
        var acc = 0
        var bits = 0
        for i: 0 .. n - 1
            var v = b64val(b[at + i])
            if v < 0 return nil end
            acc = ((acc << 6) | v) & U32
            bits += 6
            if bits >= 8
                bits -= 8
                out.add((acc >> bits) & 0xFF, 1)
            end
        end
        # 43 x 6 = 258 bits: the last 2 must be zero (one canonical spelling)
        if size(out) == 32 && (acc & ((1 << bits) - 1)) == 0 return out end
        return nil
    end

    # a public key -> 32 bytes (64 hex digits, or base64), nil = neither form.
    # Spaces (only ' ') around it are ignored.
    m.parse_key = def (key)
        if key == nil return nil end
        var b = bytes().fromstring(key)
        var at = 0
        var n = size(b)
        while at < n && b[at] == 0x20 at += 1 end
        while n > at && b[n - 1] == 0x20 n -= 1 end
        n -= at
        if n != 64 return parse_key_b64(b, at, n) end
        var out = bytes()
        for i: 0 .. 31
            var hi = hexval(b[at + 2 * i])
            var lo = hexval(b[at + 2 * i + 1])
            if hi < 0 || lo < 0 return nil end
            out.add((hi << 4) | lo, 1)
        end
        return out
    end

    # is `word` (upper-case) an item of the comma list (any case, spaces ok)?
    def in_list(list, word)
        if list == nil return false end
        var p = bytes().fromstring(list)
        var w = bytes().fromstring(word)
        var wl = size(w)
        var n = size(p)
        var i = 0
        while i < n
            while i < n && (p[i] == 0x20 || p[i] == 0x2C) i += 1 end
            var e = i
            while e < n && p[e] != 0x2C e += 1 end
            var t = e
            while t > i && p[t - 1] == 0x20 t -= 1 end
            if t - i == wl && wl > 0
                var same = true
                for k: 0 .. wl - 1
                    if toupper(p[i + k]) != w[k]
                        same = false
                        break
                    end
                end
                if same return true end
            end
            i = e
        end
        return false
    end

    def all_digits(b, at, n)
        if n == 0 return false end
        for i: at .. at + n - 1
            if !isdigit(b[i]) return false end
        end
        return true
    end

    # bytes -> a Berry string as the C reads its char array: up to the first NUL
    def cstr(b)
        for i: 0 .. size(b) - 1
            if b[i] == 0 return (i > 0) ? b[0 .. i - 1].asstring() : "" end
        end
        return b.asstring()
    end

    # `WORD [args...] [epoch]` -> out.cmd / args / t. false = no usable word. On false,
    # out keeps what the C had written so far (a cut word, the epoch, the args so far):
    # the FORMAT reply names that word.
    def parse_text(txt, out)
        if txt == nil return false end
        var len = size(txt)
        # a command whose meaning would change by cutting it is refused, never run cut
        if len > m.TEXT_MAX return false end
        # trailing . , ! ? and spaces from a phone keyboard; only at the end
        while len > 0
            var c = txt[len - 1]
            if !(isspace(c) || c == 0x2E || c == 0x2C || c == 0x21 || c == 0x3F) break end
            len -= 1
        end
        var ts = []
        var tl = []
        var i = 0
        while i < len
            while i < len && isspace(txt[i]) i += 1 end
            if i >= len break end
            if size(ts) >= 24 return false end
            var s = i
            while i < len && !isspace(txt[i]) i += 1 end
            ts.push(s)
            tl.push(i - s)
        end
        var n = size(ts)
        if n == 0 || tl[0] >= m.WORD_MAX return false end
        var cmd = bytes()
        for k: 0 .. tl[0] - 1
            var c = txt[ts[0] + k]
            if !isalnum(c) && c != 0x5F
                out.cmd = cmd.asstring()
                return false
            end
            cmd.add(toupper(c), 1)
        end
        out.cmd = cmd.asstring()

        var last = n - 1
        if n > 1 && tl[last] >= m.EPOCH_MIN_DIGITS && tl[last] <= 12 &&
           all_digits(txt, ts[last], tl[last])
            var t = 0
            for k: 0 .. tl[last] - 1 t = t * 10 + (txt[ts[last] + k] - 0x30) end
            out.t = t
            last -= 1
        end

        var args = bytes()
        for k: 1 .. last
            var need = tl[k] + (size(args) ? 1 : 0)
            if size(args) + need >= m.ARGS_MAX
                out.args = cstr(args)            # args beyond 47 chars
                return false
            end
            if size(args) args.add(0x20, 1) end
            for j: ts[k] .. ts[k] + tl[k] - 1 args.add(txt[j], 1) end
        end
        out.args = cstr(args)
        return true
    end

    def seen_add(st, pkt)
        var e = st.seen[st.seen_next]
        e.from = pkt.find("from", 0)
        e.id = pkt.find("id", 0)
        st.seen_next = (st.seen_next + 1) % m.SEEN_MAX
    end

    def seen_has(st, from, id)
        for i: 0 .. m.SEEN_MAX - 1
            var e = st.seen[i]
            if e.from == from && e.id == id && id != 0 return true end
        end
        return false
    end

    # the last token of the args, when it is 1..8 digits, may be a code (an epoch has
    # 9+ digits and was taken before). [ok, at, len]
    def code_token(c)
        var a = bytes().fromstring(c.args)
        var n = size(a)
        var k = n
        while k > 0 && a[k - 1] != 0x20 k -= 1 end
        return [n - k <= 8 && all_digits(a, k, n - k), k, n - k]
    end

    # Is the last token an answer? Exactly 6 digits: always. Another 1..8 digits: only
    # when a code with args is pending for this word and the args before the token are
    # those args (a typo, not counted); otherwise a new request, the token stays an arg.
    def is_answer(ch, c, now_us, at, len)
        var pa = ml_chal.pending_args(ch, c.cmd, now_us)
        var head = (at > 0) ? at - 1 : 0
        if len == ml_chal.DIGITS return true end
        return pa != nil && size(pa) > 0 && size(pa) == head && pa == c.args[0 .. head - 1]
    end

    def locked_verdict(ch, now_us, out)
        out.code = ml_chal.lock_minutes(ch, now_us)
        return ml_chal.lock_notice(ch, now_us) ? "lock_notice" : "locked"
    end

    # a DM that is only 6 digits: the code alone
    def is_bare_code(c)
        if size(c.args) != 0 || c.t != 0 || size(c.cmd) != ml_chal.DIGITS return false end
        var b = bytes().fromstring(c.cmd)
        return all_digits(b, 0, ml_chal.DIGITS)
    end

    def bare_path(st, pkt, now_us, out)
        var ch = st.chal[out.sender]
        var num = 0
        var d = bytes().fromstring(out.cmd)
        for i: 0 .. ml_chal.DIGITS - 1 num = num * 10 + (d[i] - 0x30) end
        seen_add(st, pkt)
        if ml_chal.locked(ch, now_us)
            out.cmd = "CODE"
            return locked_verdict(ch, now_us, out)
        end
        var r = ml_chal.answer_bare(ch, num, now_us)
        if r[0] == "ok"
            out.cmd = r[1]
            out.args = r[2]
            return "accept"
        end
        out.cmd = "CODE"
        return (r[0] == "silent") ? "chal_limit" : "bad_code"
    end

    # a timed word without an epoch: ask for a code, or answer one
    def challenge_path(st, pkt, now_us, rng, out)
        var ch = st.chal[out.sender]
        var v = "challenge"
        var r
        seen_add(st, pkt)
        if ml_chal.locked(ch, now_us) return locked_verdict(ch, now_us, out) end
        var tok = code_token(out)
        var at = tok[1]
        var len = tok[2]
        if tok[0] && is_answer(ch, out, now_us, at, len)
            var num = 0
            var a = bytes().fromstring(out.args)
            for i: at .. at + len - 1 num = num * 10 + (a[i] - 0x30) end
            out.args = (at > 1) ? out.args[0 .. at - 2] : ""
            r = ml_chal.answer(ch, out.cmd, out.args, num, len, now_us)
            v = (r == "ok") ? "accept" : "bad_code"
        else
            var q = ml_chal.request(ch, out.cmd, out.args, now_us, rng)
            r = q[0]
            if r == "ok" out.code = q[1] end
        end
        return (r == "silent") ? "chal_limit" : v
    end

    def payload_bytes(p)
        if isinstance(p, bytes) return p end
        if type(p) == "string" return bytes().fromstring(p) end
        return nil
    end

    def auth_inner(cfg, st, pkt, my_node, now, clock_valid, now_us, rng, out)
        if !isinstance(pkt, map) || !pkt.find("decoded", false) ||
           pkt.find("portnum", 0) != m.PORT_TEXT || my_node == 0 ||
           pkt.find("to", 0) != my_node || pkt.find("from", 0) == my_node
            return "ignore"
        end
        var from = pkt.find("from", 0)
        for i: 0 .. n_allow(cfg) - 1
            if cfg.allow[i].node == from
                out.sender = i
                break
            end
        end
        if out.sender < 0 return "stranger" end

        var s = cfg.allow[out.sender]
        if (cfg.require_pki || s.key_set) && !pkt.find("pki", false) return "not_pki" end
        if s.key_set
            var pk = pkt.find("pubkey")
            var key = s.key
            if key == nil key = bytes() key.resize(32) end
            if !isinstance(pk, bytes) || size(pk) != 32 || !ct_equal(pk, key)
                return "key"
            end
        end

        # the seen ring first: a repeat of a packet we answered or ran is a replay
        if seen_has(st, from, pkt.find("id", 0)) return "replay" end
        if !parse_text(payload_bytes(pkt.find("payload")), out) return "format" end

        if is_bare_code(out) return bare_path(st, pkt, now_us, out) end

        var open = in_list(cfg.open_cmds, out.cmd)
        if !open && size(cfg.commands) != 0 && !in_list(cfg.commands, out.cmd)
            return "unknown_cmd"
        end
        # one open command per sender per 10 s, whatever the word
        if open && !ml_chal.open_run_ok(st.chal[out.sender], now_us)
            seen_add(st, pkt)
            return "chal_limit"
        end

        if !open
            var w = cfg.window_s
            if out.t == 0 return challenge_path(st, pkt, now_us, rng, out) end
            if !clock_valid return "no_clock" end
            if out.t < now - w return "stale" end
            if out.t > now + w return "future" end
            if st.boot_epoch != 0 && out.t < st.boot_epoch return "before_boot" end
            # strictly newer than the sender's last: an equal time is a replay even
            # after its id left the seen ring
            if out.t <= st.last_t[out.sender] return "replay" end
            st.last_t[out.sender] = out.t
            ml_chal.reset(st.chal[out.sender])
        end

        seen_add(st, pkt)
        return "accept"
    end

    # [verdict, cmd]. Every reply to an allowed sender shares one 20 s gap: a refusal
    # that would be answered is silent beyond it, and its packet is remembered.
    m.check = def (cfg, st, pkt, my_node, now, clock_valid, now_us, rng)
        var out = ml_cmd_t()
        var v = auth_inner(cfg, st, pkt, my_node, now, clock_valid, now_us, rng, out)
        if v == "format" || v == "unknown_cmd" || v == "no_clock" || v == "future"
            seen_add(st, pkt)
            if !ml_chal.take_gap(st.chal[out.sender], now_us) v = "chal_limit" end
        end
        return [v, out]
    end

    return m
end)()

return ml_gate
