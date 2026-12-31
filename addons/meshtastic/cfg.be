# meshtastic: the add-on's settings, read once at start and checked.
#
# Ported from mesh_link_settings.c (volt-build meatpi-components 948d020),
# 2026-12-27. Differences from the C, because an add-on cannot refuse a save:
# - the allow list is four text settings, allow1..allow4, each
#   "name node key" (words separated by spaces; key may be left out only while
#   require_pki is off; an empty one is not used);
# - the C refuses the whole save when one thing is wrong. Here every problem is
#   one sentence in `errors`, and what it names is left out (fail closed): a bad
#   sender is not allowed, a bad report list or port means no reports. `state`
#   is then "config_error", so the user sees it in ${meshtastic.state}.
#
# Uses ml_gate (parse_node, parse_key), ml_pki (key_refused) and ml_report
# (ml_rep_parse, ml_report_port_refused): load those first.

class ml_cfg
    static ALLOW_KEYS = ["allow1", "allow2", "allow3", "allow4"]
    static NAME_MAX = 15
    static NODE_MAX = 10
    static KEY_MAX = 64
    static TEXT_MAX = 200                  # ML_TEXT_MAX: a report's payload cap
    # report_on_test: how report_active is compared with report_on_value
    static ACTIVE_TESTS = ["above", "at_most", "equals", "not_equals"]

    # the words of a text, split on spaces and tabs
    static def words(s)
        var out = []
        var cur = ""
        for i: 0 .. size(s) - 1
            var c = s[i]
            if c == " " || c == "\t"
                if size(cur) > 0 out.push(cur) end
                cur = ""
            else
                cur += c
            end
        end
        if size(cur) > 0 out.push(cur) end
        return out
    end

    # the items of a comma list, trimmed and upper-cased (empty ones dropped)
    static def csv_items(s)
        import string
        var out = []
        for w: string.split(s, ",")
            w = string.toupper(string.tr(w, " \t", ""))
            if size(w) > 0 && out.find(w) == nil out.push(w) end
        end
        return out
    end

    # one allowN text -> [sender map or nil, error sentence or nil]
    static def parse_sender(key, text, require_pki)
        import string
        var w = ml_cfg.words(text)
        if size(w) == 0 return [nil, nil] end          # not used
        if size(w) < 2 || size(w) > 3
            return [nil, string.format("%s: write it as name, node id and key, separated by " +
                                "spaces (for example: phone !1a2b3c9c <key>)", key)]
        end
        var name = w[0]
        var node_s = w[1]
        var key_s = size(w) == 3 ? w[2] : ""
        if size(name) > ml_cfg.NAME_MAX
            return [nil, string.format("%s: the name \"%s\" is longer than %d characters", key,
                                name, ml_cfg.NAME_MAX)]
        end
        # meshtastic.send's `to` reads "last" and node ids before names
        if name == "last" || ml_gate.parse_node(name) != nil
            return [nil, string.format("%s: the name \"%s\" is reserved (\"last\" or a node id); " +
                                "pick another", key, name)]
        end
        var node = size(node_s) <= ml_cfg.NODE_MAX ? ml_gate.parse_node(node_s) : nil
        if node == nil
            return [nil, string.format("%s: node \"%s\" is not a node id (!1a2b3c9c or 439041180)",
                                key, node_s)]
        end
        var refused = ml_pki.key_refused(require_pki, name, key_s)
        if refused != nil
            return [nil, string.format("%s: %s", key, refused)]
        end
        var pub = nil
        if size(key_s) > 0
            pub = size(key_s) <= ml_cfg.KEY_MAX ? ml_gate.parse_key(key_s) : nil
            if pub == nil
                return [nil, string.format("%s: key not recognised; paste the Public Key from " +
                                    "Meshtastic (Security > Public Key) or 64 hex", key)]
            end
        end
        return [{"name": name, "node": node, "key": pub, "key_set": pub != nil}, nil]
    end

    static def int_of(s, k, def_v)
        var v = s.find(k)
        return type(v) == "int" ? v : def_v
    end

    static def str_of(s, k)
        var v = s.find(k)
        return type(v) == "string" ? v : ""
    end

    static def bool_of(s, k, def_v)
        var v = s.find(k)
        return type(v) == "bool" ? v : def_v
    end

    # settings() -> the configuration (ml_config_t's fields) plus `errors` and `state`
    static def parse(s)
        import string
        var errors = []
        var auth = {
            "require_pki": ml_cfg.bool_of(s, "require_pki", true),
            "window_s": ml_cfg.int_of(s, "window_s", 180),
            "open_cmds": ml_cfg.str_of(s, "open_cmds"),
            "commands": ml_cfg.str_of(s, "commands"),
            "allow": [],
        }
        # a command in both lists asks for a code (0.1.5): the safe side wins,
        # and the overlap is an error the user sees
        var code_cmds = ml_cfg.csv_items(auth["commands"])
        var keep = []
        for w: ml_cfg.csv_items(auth["open_cmds"])
            if code_cmds.find(w) != nil
                errors.push(string.format("open_cmds: %s is also under 'Ask for a code first', " +
                            "so it asks for a code. Keep it in one list only.", w))
            else
                keep.push(w)
            end
        end
        auth["open_cmds"] = keep.concat(",")

        for k: ml_cfg.ALLOW_KEYS
            var r = ml_cfg.parse_sender(k, ml_cfg.str_of(s, k), auth["require_pki"])
            var snd = r[0]
            if r[1] != nil errors.push(r[1]) end
            if snd != nil
                var twice = false
                for o: auth["allow"]
                    if o["node"] == snd["node"] twice = true end
                end
                if twice
                    errors.push(string.format("%s: node %s is listed twice", k,
                                       ml_cfg.words(s[k])[1]))
                else
                    auth["allow"].push(snd)
                end
            end
        end

        var c = {
            "enabled": ml_cfg.bool_of(s, "enabled", false),
            "reply_refusals": ml_cfg.bool_of(s, "reply_refusals", true),
            "heartbeat_s": ml_cfg.int_of(s, "heartbeat_s", 300),
            "report_to": ml_cfg.str_of(s, "report_to"),
            "report_active": ml_cfg.str_of(s, "report_active"),
            "report_on_test": ml_cfg.str_of(s, "report_on_test"),
            "report_on_value": 0.0,
            "hop_limit": ml_cfg.int_of(s, "hop_limit", 0),
            "report_retries": ml_cfg.int_of(s, "report_retries", 3),
            "report_ack_s": ml_cfg.int_of(s, "report_ack_s", 60),
            "report_idle_s": ml_cfg.int_of(s, "report_idle_s", 0),
            "report_port": ml_cfg.int_of(s, "report_port", 256),
            "auth": auth,
            "rep": nil,
        }

        # the car-on test (0.1.4). Empty test: "above"; empty number: 0, so an
        # older configuration keeps "above 0". A bad one fails closed: the car
        # counts as off (reports paced by report_idle_s), never as always on.
        if c["report_on_test"] == ""  c["report_on_test"] = "above"  end
        if ml_cfg.ACTIVE_TESTS.find(c["report_on_test"]) == nil
            errors.push(string.format("report_on_test: %s is not one of %s",
                        c["report_on_test"], ml_cfg.ACTIVE_TESTS.concat(", ")))
            c["report_on_test"] = "off"
        end
        var avs = ml_cfg.str_of(s, "report_on_value")
        if avs != ""
            var ab = bytes().fromstring(avs)
            var ar = ml_report._strtod(ab, 0)
            if ar == nil || ar[1] != size(ab)
                errors.push(string.format("report_on_value: %s is not a number", avs))
                c["report_on_test"] = "off"
            else
                c["report_on_value"] = ar[0]
            end
        end

        var port = ml_report.ml_report_port_refused(c["report_port"])
        var rep = ml_report.ml_rep_parse(ml_cfg.str_of(s, "report"), ml_cfg.TEXT_MAX)
        if port["refused"]
            errors.push(port["err"])
        elif !rep["ok"]
            errors.push(rep["err"])
        else
            c["rep"] = rep["d"]
        end

        c["errors"] = errors
        c["state"] = size(errors) > 0 ? "config_error" : "ok"
        return c
    end
end

return ml_cfg
