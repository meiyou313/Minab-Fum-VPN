#!/usr/bin/env python3
"""Code-quality sweep guard (batch D).

Fails if production code regains TODO/FIXME/unimplemented!/todo! markers
or if an i18n key is defined but never referenced from the UI sources.
Test code (#[cfg(test)] modules and *.test.*) is exempt from the marker
check; panic! in tests is fine and not checked.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCAN = ["crates", "src", "src-tauri/src", "scripts"]
SKIP_DIRS = {"node_modules", "target", "third_party", "staging", "dist"}
MARKERS = re.compile(r"\b(TODO|FIXME)\b|unimplemented!|todo!")


def prod_lines(path):
    """Yield (lineno, line) outside #[cfg(test)] modules."""
    in_test = False
    depth = 0
    for i, line in enumerate(path.read_text(encoding="utf-8", errors="ignore").splitlines(), 1):
        if "#[cfg(test)]" in line:
            in_test, depth = True, 0
        if in_test:
            depth += line.count("{") - line.count("}")
            if depth <= 0 and "}" in line:
                in_test = False
            continue
        yield i, line


def main():
    problems = []
    for base in SCAN:
        for path in (ROOT / base).rglob("*"):
            if path.suffix not in {".rs", ".ts", ".py"}:
                continue
            if SKIP_DIRS & set(path.parts) or path.name == "check_wiring.py":
                continue
            for lineno, line in prod_lines(path):
                if MARKERS.search(line):
                    problems.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()}")

    i18n = (ROOT / "src/i18n.ts").read_text(encoding="utf-8")
    ui = "\n".join(
        p.read_text(encoding="utf-8", errors="ignore")
        for p in (ROOT / "src").glob("*.ts")
        if p.name != "i18n.ts"
    )
    en = re.search(r"\ben:\s*\{(.*?)\n  \},", i18n, re.S)
    if en:
        for key in re.findall(r"^\s+(\w+):", en.group(1), re.M):
            if key not in ui:
                problems.append(f"src/i18n.ts: unused i18n key {key}")

    if problems:
        print("\n".join(problems))
        return 1
    print("OK: no TODO/unimplemented markers, no unused i18n keys")
    return 0


if __name__ == "__main__":
    sys.exit(main())
