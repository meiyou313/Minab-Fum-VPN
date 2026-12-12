#!/usr/bin/env python3
"""i18n completeness check for src/i18n.ts (fa/en/zh/ru).

Fails (exit 1) when: a language table misses/extra keys vs `en`,
a value is empty, or a {placeholder} set differs from the English
source. Values identical to English are reported as warnings only
(proper nouns / protocol names legitimately match).
"""
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "i18n.ts"
LANGS = ["en", "fa", "zh", "ru"]


def parse_tables(text):
    tables = {}
    for lang in LANGS:
        m = re.search(rf"^const {lang}\b[^=]*=\s*{{", text, re.M)
        if not m:
            raise SystemExit(f"table {lang} not found")
        start = m.end()
        depth, i, in_str, esc = 1, start, False, False
        while i < len(text) and depth:
            c = text[i]
            if in_str:
                if esc:
                    esc = False
                elif c == "\\":
                    esc = True
                elif c == '"':
                    in_str = False
            elif c == '"':
                in_str = True
            elif c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
            i += 1
        body = text[start : i - 1]
        entries = {}
        for km in re.finditer(r'^\s*([A-Za-z0-9_]+):\s*"((?:[^"\\]|\\.)*)"\s*,?\s*$', body, re.M):
            entries[km.group(1)] = km.group(2)
        tables[lang] = entries
    return tables


def placeholders(s):
    return sorted(re.findall(r"\{([A-Za-z0-9_]+)\}", s))


def main():
    tables = parse_tables(SRC.read_text(encoding="utf-8"))
    en = tables["en"]
    errors, warnings = [], []
    for lang in LANGS[1:]:
        t = tables[lang]
        for k in sorted(set(en) - set(t)):
            errors.append(f"{lang}: missing key {k}")
        for k in sorted(set(t) - set(en)):
            errors.append(f"{lang}: extra key {k}")
        same = 0
        for k in sorted(set(en) & set(t)):
            if not t[k].strip():
                errors.append(f"{lang}: empty value {k}")
            if placeholders(t[k]) != placeholders(en[k]):
                errors.append(
                    f"{lang}: placeholder mismatch {k}: {placeholders(t[k])} != {placeholders(en[k])}"
                )
            if t[k] == en[k] and re.search(r"[A-Za-z]{4,}", en[k]):
                same += 1
        if same:
            warnings.append(f"{lang}: {same} values identical to English (review)")
    print(f"keys: en={len(en)} " + " ".join(f"{l}={len(tables[l])}" for l in LANGS[1:]))
    for w in warnings:
        print("WARN", w)
    for e in errors:
        print("ERROR", e)
    if errors:
        print(f"FAIL: {len(errors)} error(s)")
        return 1
    print("OK: all languages complete, placeholders match")
    return 0


if __name__ == "__main__":
    sys.exit(main())
