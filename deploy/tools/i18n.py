#!/usr/bin/env python3
"""Backend translations of the plugins without gettext tools (stdlib only).

    python3 deploy/tools/i18n.py extract   # collect _("...") from the code into locale/<lang>/LC_MESSAGES/django.po
    python3 deploy/tools/i18n.py compile   # .po -> .mo (committed; Django loads <app>/locale automatically)
    python3 deploy/tools/i18n.py check     # exit 1 if a .po misses a string, has an empty translation
                                           # or the .mo is not up to date (run in the unit tests)
"""
import ast
import os
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PACKAGES = ["core/taiga_contrib_authcore", "mfa/taiga_contrib_mfa",
            "oidc/taiga_contrib_oidcmulti", "tokens/taiga_contrib_agenttokens"]
LANGS = ["de"]
GETTEXT_NAMES = {"_", "gettext", "gettext_lazy"}


def _const_str(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        a, b = _const_str(node.left), _const_str(node.right)
        return a + b if a is not None and b is not None else None
    return None


def extract(pkg):
    found = []
    base = os.path.join(ROOT, pkg)
    for dirpath, dirnames, filenames in os.walk(base):
        dirnames[:] = sorted(d for d in dirnames if d not in ("migrations", "__pycache__", "locale"))
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8") as fh:
                tree = ast.parse(fh.read(), filename=path)
            for node in ast.walk(tree):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                        and node.func.id in GETTEXT_NAMES and node.args):
                    s = _const_str(node.args[0])
                    if s and s not in found:
                        found.append(s)
    return found


def _unquote(s):
    s = s.strip()
    assert s.startswith('"') and s.endswith('"'), s
    return s[1:-1].encode("utf-8").decode("unicode_escape").encode("latin-1").decode("utf-8")


def _quote(s):
    return '"' + s.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\t", "\\t") + '"'


def read_po(path):
    """{msgid: msgstr} (no plurals, no contexts)."""
    out, key, cur, msgid, msgstr = {}, None, None, None, None
    if not os.path.exists(path):
        return out

    def flush():
        if msgid is not None and msgstr is not None:
            out[msgid] = msgstr

    with open(path, encoding="utf-8") as fh:
        for line in fh:
            line = line.rstrip("\n")
            if line.startswith("msgid "):
                flush()
                msgid, msgstr, cur = _unquote(line[6:]), None, "id"
            elif line.startswith("msgstr "):
                msgstr, cur = _unquote(line[7:]), "str"
            elif line.startswith('"'):
                if cur == "id":
                    msgid += _unquote(line)
                elif cur == "str":
                    msgstr += _unquote(line)
        flush()
    return out


HEADER = "Content-Type: text/plain; charset=UTF-8\nLanguage: {lang}\n"


def write_po(path, lang, ids, existing):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    lines = ["# taiga-auth backend messages (deploy/tools/i18n.py extract)", 'msgid ""',
             "msgstr " + _quote(HEADER.format(lang=lang)), ""]
    for msgid in ids:
        lines += ["msgid " + _quote(msgid), "msgstr " + _quote(existing.get(msgid, "")), ""]
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def mo_bytes(entries):
    """GNU .mo for {msgid: msgstr} (incl. the header entry "")."""
    items = sorted((k.encode("utf-8"), v.encode("utf-8")) for k, v in entries.items() if v or k == "")
    n = len(items)
    ids = b"".join(k + b"\0" for k, _ in items)
    strs = b"".join(v + b"\0" for _, v in items)
    start = 7 * 4 + n * 16
    o_ids, o_strs = [], []
    pos = start
    for k, _ in items:
        o_ids += [len(k), pos]
        pos += len(k) + 1
    for _, v in items:
        o_strs += [len(v), pos]
        pos += len(v) + 1
    header = struct.pack("Iiiiiii", 0x950412de, 0, n, 7 * 4, 7 * 4 + n * 8, 0, 0)
    return header + struct.pack("%di" % (2 * n), *o_ids) + struct.pack("%di" % (2 * n), *o_strs) + ids + strs


def paths(pkg, lang):
    d = os.path.join(ROOT, pkg, "locale", lang, "LC_MESSAGES")
    return os.path.join(d, "django.po"), os.path.join(d, "django.mo")


def main(cmd):
    problems = []
    for pkg in PACKAGES:
        ids = extract(pkg)
        for lang in LANGS:
            po, mo = paths(pkg, lang)
            existing = read_po(po)
            if cmd == "extract":
                if ids:
                    write_po(po, lang, ids, existing)
                continue
            entries = {"": HEADER.format(lang=lang), **{k: v for k, v in existing.items() if k}}
            if cmd == "compile":
                if ids:
                    with open(mo, "wb") as fh:
                        fh.write(mo_bytes(entries))
                continue
            # check
            missing = [i for i in ids if not existing.get(i)]
            if missing:
                problems.append(f"{po}: missing/empty: {missing}")
            if ids and (not os.path.exists(mo) or open(mo, "rb").read() != mo_bytes(entries)):
                problems.append(f"{mo}: not up to date (run compile)")
    for p in problems:
        print(p)
    return 1 if problems else 0


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("extract", "compile", "check"):
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
