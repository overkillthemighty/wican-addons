#!/usr/bin/env python3
# Pack an add-on for installing: a copy of its folder with the comments and the
# indentation of every .be file removed. Every line break is kept, so a line
# number in an error on the device is the line in the source.
#
#   tools/pack.py <add-on folder> <output folder> [--wca <folder>]
#
# --wca also writes the package <id>-<version>.wca into <folder>: an
# uncompressed ustar tar of the packed files, manifest.json first, then
# ui.json, then the .be files by name (the firmware's POST /api/addons/install
# and the Add-ons page's Install button take it). Times, owners and modes are
# fixed, so the same source gives the same bytes.
#
# The engine allows 96 KB of source per add-on, comments included; a large,
# well-commented add-on (addons/meshtastic) only fits packed. harness/run.sh checks
# and tests the packed copy, so what is tested is what is installed.
#
# Copied: manifest.json, ui.json (the settings page, checked against the
# manifest first) and every .be file (packed). Not copied: test/, README.md
# and other files the device does not load.
import io
import json
import os
import re
import sys
import tarfile

UI_MAX = 16384                  # the firmware's GET /api/addons/<id>/ui cap
KINDS = {"bool": {"toggle"},
         "int": {"number", "choice"},
         "string": {"text", "choice", "words", "scripts", "value", "pattern"}}


def check_ui(data, manifest, path):
    """ui.json against the manifest's settings: every problem, as sentences."""
    errs = []
    if len(data) > UI_MAX:
        errs.append(f"it is {len(data)} bytes, more than {UI_MAX}")
    try:
        ui = json.loads(data)
    except ValueError as e:
        return [f"not JSON: {e}"]
    types = {s["key"]: s["type"] for s in manifest.get("settings", [])}
    if ui.get("ui") != 1:
        errs.append('"ui" must be 1')
    rows = set()
    seen = set()

    def text(where, f, k, cap):
        v = f.get(k)
        if v is not None and (not isinstance(v, str) or len(v) > cap):
            errs.append(f"{where}: {k} must be a text of {cap} characters at most")

    def cond(where, c):
        if c is not None and (not isinstance(c, dict) or c.get("key") not in types):
            errs.append(f"{where}: show_if must name a setting key")

    for gi, g in enumerate(ui.get("groups", [])):
        gw = f"group {gi + 1} ({g.get('title', '?')})"
        text(gw, g, "title", 60)
        text(gw, g, "intro", 400)
        cond(gw, g.get("show_if"))
        for fi, f in enumerate(g.get("fields", [])):
            fw = f"{gw} field {fi + 1}"
            text(fw, f, "label", 60)
            text(fw, f, "help", 400)
            cond(fw, f.get("show_if"))
            kind = f.get("kind")
            if kind == "rows":
                keys = f.get("keys", [])
                if not f.get("id") or not keys or not f.get("columns"):
                    errs.append(f"{fw}: rows needs id, keys and columns")
                for k in keys:
                    if types.get(k) != "string":
                        errs.append(f"{fw}: {k} is not a text setting")
                    seen.add(k)
                for c in f.get("columns", []):
                    if c.get("pattern"):
                        try:
                            re.compile(c["pattern"])
                        except re.error:
                            errs.append(f"{fw}: column {c.get('name')} has a bad pattern")
                rows.add(f.get("id"))
                continue
            k = f.get("key")
            if k not in types:
                errs.append(f"{fw}: {k!r} is not a setting in the manifest")
                continue
            if k in seen:
                errs.append(f"{fw}: {k} is shown twice")
            seen.add(k)
            if kind is not None and kind not in KINDS[types[k]]:
                errs.append(f"{fw}: kind {kind} does not fit the {types[k]} setting {k}")
            if f.get("regex"):
                try:
                    re.compile(f["regex"])
                except re.error:
                    errs.append(f"{fw}: bad regex")
    for g in ui.get("groups", []):
        for f in g.get("fields", []):
            cf = f.get("choices_from")
            if cf is not None and cf not in rows:
                errs.append(f"choices_from {cf!r} names no rows field")
    left = [k for k in types if k not in seen]
    if left:
        print(f"pack: {path}: settings not on the page (shown nowhere): {', '.join(left)}")
    return errs


def pack_be(text, path):
    """Berry source -> the same lines without comments and indentation."""
    out = []
    i = 0
    n = len(text)
    line = []
    lineno = 1
    in_block = False
    while i < n:
        c = text[i]
        if in_block:                        # #- ... -#
            if c == '-' and i + 1 < n and text[i + 1] == '#':
                in_block = False
                i += 2
                continue
            if c == '\n':
                out.append(''.join(line).strip())
                line = []
                lineno += 1
            i += 1
            continue
        if c == '#':
            if i + 1 < n and text[i + 1] == '-':
                in_block = True
                i += 2
                continue
            while i < n and text[i] != '\n':  # to the end of the line
                i += 1
            continue
        if c == '"' or c == "'":
            q = c
            line.append(c)
            i += 1
            while i < n and text[i] != q:
                if text[i] == '\n':
                    sys.exit(f"pack: {path}:{lineno}: a string runs past the end of "
                             "the line; not packed")
                if text[i] == '\\' and i + 1 < n:
                    line.append(text[i])
                    i += 1
                line.append(text[i])
                i += 1
            if i >= n:
                sys.exit(f"pack: {path}:{lineno}: a string is not closed")
            line.append(q)
            i += 1
            continue
        if c == '\n':
            out.append(''.join(line).strip())
            line = []
            lineno += 1
            i += 1
            continue
        line.append(c)
        i += 1
    if in_block:
        sys.exit(f"pack: {path}: a #- comment is not closed")
    out.append(''.join(line).strip())
    return '\n'.join(out)


def write_wca(dst, wca_dir):
    """The packed folder @dst as <id>-<version>.wca in @wca_dir; its path."""
    with open(os.path.join(dst, "manifest.json"), encoding="utf-8") as f:
        man = json.load(f)
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", str(man.get("version", "0")))
    path = os.path.join(wca_dir, f"{man['id']}-{safe}.wca")
    names = sorted(os.listdir(dst))
    order = ([n for n in ("manifest.json", "ui.json") if n in names] +
             [n for n in names if n.endswith(".be")])
    os.makedirs(wca_dir, exist_ok=True)
    with tarfile.open(path, "w", format=tarfile.USTAR_FORMAT) as t:
        for n in order:
            with open(os.path.join(dst, n), "rb") as f:
                data = f.read()
            info = tarfile.TarInfo(n)
            info.size = len(data)
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            t.addfile(info, io.BytesIO(data))
    return path


def main():
    args = sys.argv[1:]
    wca_dir = None
    if len(args) == 4 and args[2] == "--wca":
        wca_dir = args[3]
        args = args[:2]
    if len(args) != 2:
        sys.exit("usage: tools/pack.py <add-on folder> <output folder> [--wca <folder>]")
    src, dst = args
    if not os.path.isfile(os.path.join(src, "manifest.json")):
        sys.exit(f"pack: {src} has no manifest.json")
    os.makedirs(dst, exist_ok=True)
    for old in os.listdir(dst):             # a stale file must not ship
        p = os.path.join(dst, old)
        if os.path.isfile(p):
            os.remove(p)
    before = after = 0
    for name in sorted(os.listdir(src)):
        p = os.path.join(src, name)
        if not os.path.isfile(p):
            continue
        if name == "manifest.json":
            with open(p, "rb") as f:
                data = f.read()
            with open(os.path.join(dst, name), "wb") as f:
                f.write(data)
        elif name == "ui.json":
            with open(p, "rb") as f:
                data = f.read()
            with open(os.path.join(src, "manifest.json"), encoding="utf-8") as f:
                manifest = json.load(f)
            errs = check_ui(data, manifest, p)
            if errs:
                sys.exit("pack: " + p + ":\n  " + "\n  ".join(errs))
            with open(os.path.join(dst, name), "wb") as f:
                f.write(data)
        elif name.endswith(".be"):
            with open(p, encoding="utf-8", newline="") as f:
                text = f.read().replace("\r\n", "\n")
            packed = pack_be(text, p)
            before += len(text.encode("utf-8"))
            after += len(packed.encode("utf-8"))
            with open(os.path.join(dst, name), "w", encoding="utf-8", newline="\n") as f:
                f.write(packed)
    print(f"pack: {src} -> {dst}: .be files {before} -> {after} bytes")
    if wca_dir is not None:
        path = write_wca(dst, wca_dir)
        print(f"pack: {path}: {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    main()
