# meshtastic: challenge codes for timed commands typed by a person (pure).
# Ported from mesh_link_chal.c / mesh_link_chal.h (volt-build meatpi-components 948d020),
# 2026-12-27.
#
# A timed word sent without a time is answered with a 6-digit code; the word with that
# code appended runs. A code is valid 120 s, single use, bound to (sender, word, args).
# Every rule and number is the C's; see mesh_link_chal.h for the threat model.
# Results are the C enum words in lower case: "ok", "bad", "silent".
# Times are monotonic microseconds (int). `rng` is a function returning 0..2^32-1,
# called exactly where and as often as the C calls ml_rng_fn.

var ml_chal = (def ()
    var m = module("ml_chal")

    m.CMD_MAX = 16                          # = ML_WORD_MAX, incl. the C's NUL
    m.ARGS_MAX = 48                         # = ML_ARGS_MAX, incl. the C's NUL
    m.DIGITS = 6
    m.MOD = 1000000
    m.HIST = 16
    m.SLOTS = 4
    m.TTL_S = 120
    m.GAP_S = 20
    m.BAD_MAX = 3
    m.LOCK_S = 10 * 60
    m.LOCK_MAX_S = 24 * 3600
    m.DECAY_S = 24 * 3600
    m.LEVEL_MAX = 8
    m.OPEN_GAP_S = 10
    m.TTL_US = m.TTL_S * 1000000
    m.GAP_US = m.GAP_S * 1000000
    m.OPEN_GAP_US = m.OPEN_GAP_S * 1000000

    var US = 1000000
    var U32 = 0xFFFFFFFF

    # ml_chal_slot_t
    class ml_chal_slot_t
        var used, issued_us, code, lru, seq, cmd, args
        def init()
            self.used = false
            self.issued_us = 0
            self.code = 0
            self.lru = 0
            self.seq = 0
            self.cmd = ""
            self.args = ""
        end
    end

    # ml_chal_t: init() is the C's memset to zero
    class ml_chal_t
        var slot, tick, issued, replied, locked, notified, has_bad, open_ran
        var open_us, reply_us, lock_until_us, last_bad_us, bad, level
        var hist_n, hist_next, hist
        def init()
            self.slot = []
            for i: 0 .. 3 self.slot.push(ml_chal_slot_t()) end
            self.tick = 0
            self.issued = 0
            self.replied = false
            self.locked = false
            self.notified = false
            self.has_bad = false
            self.open_ran = false
            self.open_us = 0
            self.reply_us = 0
            self.lock_until_us = 0
            self.last_bad_us = 0
            self.bad = 0
            self.level = 0
            self.hist_n = 0
            self.hist_next = 0
            self.hist = []
            for i: 0 .. 15 self.hist.push(0) end
        end
    end

    m.state = def () return ml_chal_t() end
    m.slot_t = def () return ml_chal_slot_t() end

    # snprintf into a char[cap]: at most cap - 1 bytes (byte-wise, as the C)
    def cut(s, cap)
        if size(s) > cap - 1 return s[0 .. cap - 2] end
        return s
    end
    m.cut = cut

    def in_hist(c, code)
        for i: 0 .. c.hist_n - 1
            if c.hist[i] == code return true end
        end
        return false
    end

    # a code not among the last 16: re-draw a few times, then step up from the last
    # draw (always ends: 16 entries against 10^6 codes)
    def draw(c, rng)
        var r = 0
        for i: 0 .. 7
            r = ((rng != nil) ? (rng() & U32) : 0) % m.MOD
            if !in_hist(c, r) return r end
        end
        while in_hist(c, r)
            r = (r + 1) % m.MOD
        end
        return r
    end

    def take_gap(c, now_us)
        if c.replied && now_us - c.reply_us < m.GAP_US return false end
        c.replied = true
        c.reply_us = now_us
        return true
    end
    m.take_gap = take_gap

    m.locked = def (c, now_us)
        if c.locked && now_us >= c.lock_until_us c.locked = false end
        return c.locked
    end

    m.lock_minutes = def (c, now_us)
        if !c.locked || now_us >= c.lock_until_us return 0 end
        return ((c.lock_until_us - now_us + 60 * US - 1) / (60 * US)) & U32
    end

    m.lock_notice = def (c, now_us)
        if c.notified || !take_gap(c, now_us) return false end
        c.notified = true
        return true
    end

    def find_slot(c, cmd)
        for i: 0 .. m.SLOTS - 1
            var s = c.slot[i]
            if s.used && s.cmd == cmd return s end
        end
        return nil
    end

    def live(s, now_us)
        return s != nil && s.used && now_us - s.issued_us <= m.TTL_US
    end

    m.pending_args = def (c, cmd, now_us)
        var s = find_slot(c, cmd)
        return live(s, now_us) ? s.args : nil
    end

    # the slot for a new code: a free one, else the least recently used expired one,
    # else the least recently used
    def victim(c, now_us)
        var old = nil
        var lru = c.slot[0]
        for i: 0 .. m.SLOTS - 1
            var s = c.slot[i]
            if !s.used return s end
            if !live(s, now_us) && (old == nil || s.lru < old.lru) old = s end
            if s.lru < lru.lru lru = s end
        end
        return (old != nil) ? old : lru
    end

    # [res, code]: res "ok" with the code to send (new, or the pending one again for the
    # same word and args), or "silent" (code nil) inside the reply gap
    m.request = def (c, cmd, args, now_us, rng)
        if !take_gap(c, now_us) return ["silent", nil] end
        var s = find_slot(c, cmd)
        if !live(s, now_us) || s.args != args
            if s == nil s = victim(c, now_us) end
            s.code = draw(c, rng)
            c.hist[c.hist_next] = s.code
            c.hist_next = (c.hist_next + 1) % m.HIST
            if c.hist_n < m.HIST c.hist_n += 1 end
            s.used = true
            c.issued = (c.issued + 1) & U32
            s.seq = c.issued
            s.issued_us = now_us
            s.cmd = cut(cmd, m.CMD_MAX)
            s.args = cut(args, m.ARGS_MAX)
        end
        c.tick = (c.tick + 1) & U32
        s.lru = c.tick
        return ["ok", s.code]
    end

    def reset(c)
        c.bad = 0
        c.locked = false
    end
    m.reset = reset

    def lock_out(c, now_us)
        var s = m.LOCK_S << c.level
        if s > m.LOCK_MAX_S s = m.LOCK_MAX_S end
        c.locked = true
        c.notified = false
        c.lock_until_us = now_us + s * US
        c.last_bad_us = c.lock_until_us        # the level decays from its end
        if c.level < m.LEVEL_MAX c.level += 1 end
        c.bad = 0
    end

    # one counted bad answer; the level first decays by one per 24 h since the end of
    # the sender's last lockout, else its last bad answer (and a counter that old starts
    # again). Integer division truncates toward zero, as in C.
    def count_bad(c, now_us)
        if c.has_bad
            var steps = (now_us - c.last_bad_us) / (m.DECAY_S * US)
            if steps > 0
                c.level = (steps >= c.level) ? 0 : c.level - steps
                c.bad = 0
            end
        end
        c.has_bad = true
        c.last_bad_us = now_us
        c.bad += 1
        if c.bad >= m.BAD_MAX lock_out(c, now_us) end
    end

    # `value` is the typed number, `ndigits` its length. Only an answer of exactly
    # 6 digits counts toward the lockout.
    m.answer = def (c, cmd, args, value, ndigits, now_us)
        var s = find_slot(c, cmd)
        if live(s, now_us) && ndigits == m.DIGITS && s.code == value && s.args == args
            s.used = false
            c.replied = false                  # lock, code, answer, unlock
            reset(c)
            return "ok"
        end
        if ndigits == m.DIGITS count_bad(c, now_us) end
        return take_gap(c, now_us) ? "bad" : "silent"
    end

    # a bare 6-digit code against the most recently issued live slot only.
    # [res, cmd, args]: cmd and args are the slot's on "ok", nil otherwise.
    m.answer_bare = def (c, value, now_us)
        var newest = nil
        for i: 0 .. m.SLOTS - 1
            var s = c.slot[i]
            if live(s, now_us) && (newest == nil || s.seq > newest.seq) newest = s end
        end
        if newest != nil && newest.code == value
            var cmd = cut(newest.cmd, m.CMD_MAX)
            var args = cut(newest.args, m.ARGS_MAX)
            newest.used = false
            c.replied = false                  # paste, answer, next word
            reset(c)
            return ["ok", cmd, args]
        end
        count_bad(c, now_us)
        return [take_gap(c, now_us) ? "bad" : "silent", nil, nil]
    end

    m.open_run_ok = def (c, now_us)
        if c.open_ran && now_us - c.open_us < m.OPEN_GAP_US return false end
        c.open_ran = true
        c.open_us = now_us
        return true
    end

    return m
end)()

return ml_chal
