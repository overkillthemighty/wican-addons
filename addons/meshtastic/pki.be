# meshtastic: PKI-only sends and their refusals (pure).
# Ported from mesh_link_pki.c / mesh_link_pki.h (volt-build meatpi-components 948d020),
# 2026-12-27.
#
# While require_pki is on, every unicast is sent PKI-only with the allow-list key pinned,
# so a reply or a report never leaves under the shared channel key. A routing error that
# says "the node refused to send it PKI" is believed only when every check of
# refusal_accept() holds. The cfg is an ml_gate cfg (fields allow, n_allow, require_pki).

var ml_pki = (def ()
    import string
    var m = module("ml_pki")

    # Routing.Error values that mean "the node refused to send it PKI"
    m.ROUTING_PKI_FAILED = 34
    m.ROUTING_PKI_UNKNOWN_PUBKEY = 35
    m.ROUTING_PKI_SEND_FAIL_PUBKEY = 39
    m.SENT_MAX = 8
    m.REFUSAL_WINDOW_US = 5 * 1000 * 1000
    m.WARN_US = 60 * 1000 * 1000
    m.NODE_BCAST = 0xFFFFFFFF
    m.ALLOW_MAX = 4

    # ml_sent_t: the last PKI-only packets we sent
    class ml_sent_t
        var id, to, at_us, next
        def init()
            self.id = [0, 0, 0, 0, 0, 0, 0, 0]
            self.to = [0, 0, 0, 0, 0, 0, 0, 0]
            self.at_us = [0, 0, 0, 0, 0, 0, 0, 0]
            self.next = 0
        end
    end

    # ml_pki_warn_t
    class ml_pki_warn_t
        var at_us, suppressed
        def init() self.at_us = 0 self.suppressed = 0 end
    end

    m.sent = def () return ml_sent_t() end
    m.warn = def () return ml_pki_warn_t() end

    def is_refusal(e)
        return e == m.ROUTING_PKI_FAILED || e == m.ROUTING_PKI_UNKNOWN_PUBKEY ||
               e == m.ROUTING_PKI_SEND_FAIL_PUBKEY
    end
    m.is_refusal = is_refusal

    # [pki, pubkey]: whether a unicast to `to` is sent PKI-only, and the allow-list key
    # to pin (bytes, or nil). Never PKI for a broadcast, or with require_pki off.
    m.pki_for = def (cfg, to)
        if !cfg.require_pki || to == m.NODE_BCAST return [false, nil] end
        var n = size(cfg.allow)
        if cfg.n_allow != nil && cfg.n_allow < n n = cfg.n_allow end
        if n > m.ALLOW_MAX n = m.ALLOW_MAX end
        for i: 0 .. n - 1
            var s = cfg.allow[i]
            if s.node == to && s.key_set
                var k = s.key
                if k == nil k = bytes() k.resize(32) end     # the C's zero array
                return [true, k]
            end
        end
        return [true, nil]
    end

    # Settings rule: with require_pki on, an `allow` item needs a key. The sentence, or
    # nil. err_len (optional) is the C buffer size: cut to err_len - 1 bytes.
    m.key_refused = def (require_pki, name, key, err_len)
        if !require_pki || (key != nil && size(key) != 0) return nil end
        var s = string.format("allow \"%s\": key required while require_pki is on "
                              "(Meshtastic: Security > Public Key)", name)
        if err_len != nil
            if err_len <= 1 return "" end
            if size(s) > err_len - 1 s = s[0 .. err_len - 2] end
        end
        return s
    end

    m.sent_note = def (s, id, to, at_us)
        s.to[s.next] = to
        s.at_us[s.next] = at_us
        s.id[s.next] = id
        s.next = (s.next + 1) % m.SENT_MAX
    end

    m.sent_drop = def (s, id)
        for i: 0 .. m.SENT_MAX - 1
            if id != 0 && s.id[i] == id s.id[i] = 0 end
        end
    end

    # [to, at_us] of the entry for `id`, or nil
    def sent_find(s, id)
        if id == 0 return nil end
        for i: 0 .. m.SENT_MAX - 1
            if s.id[i] == id return [s.to[i], s.at_us[i]] end
        end
        return nil
    end
    m.sent_find = sent_find

    # Is this ROUTING packet really the node refusing a PKI-only send of ours? All must
    # hold: a refusal error, from our own node, a request_id we sent PKI-only at most
    # REFUSAL_WINDOW_US ago, transport INTERNAL (0). The destination, or nil.
    m.refusal_accept = def (s, my_node, from, request_id, error, transport, now_us)
        if !is_refusal(error) || my_node == 0 || from != my_node || transport != 0
            return nil
        end
        var f = sent_find(s, request_id)
        if f == nil || now_us < f[1] || now_us - f[1] > m.REFUSAL_WINDOW_US return nil end
        return f[0]
    end

    # [due, skipped]: one WARN per WARN_US; skipped = refusals held back since the last
    # (nil when not due)
    m.warn_due = def (w, now_us)
        if w.at_us != 0 && now_us - w.at_us < m.WARN_US
            w.suppressed = (w.suppressed + 1) & 0xFFFFFFFF
            return [false, nil]
        end
        var skipped = w.suppressed
        w.at_us = (now_us != 0) ? now_us : 1
        w.suppressed = 0
        return [true, skipped]
    end

    return m
end)()

return ml_pki
