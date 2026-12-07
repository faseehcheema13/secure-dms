"""Run the whole suite:  ./run.sh test   (or python -m tests [--no-docs] [-k text])

Executes the unit/behaviour tests and the seven Part 3 attack scenarios, prints a summary and
(re)generates docs/08_security_test_report.md and docs/09_test_evidence.txt from the REAL run.
"""
from __future__ import annotations

import argparse
import datetime
import platform
import sys
import time
import traceback
from importlib import metadata
from pathlib import Path

from . import helpers, scenarios, test_unit, test_web  # noqa: F401  (importing registers the tests)

DOCS = Path(__file__).resolve().parents[1] / "docs"
GREEN, RED, DIM, RESET = ("\033[32m", "\033[31m", "\033[2m", "\033[0m") if sys.stdout.isatty() else ("", "", "", "")


class Transcript:
    """Print to the console and remember every line for docs/09_test_evidence.txt."""

    def __init__(self):
        self.lines = []

    def __call__(self, text=""):
        print(text)
        for part in str(text).split("\n"):
            self.lines.append(part.replace(GREEN, "").replace(RED, "").replace(DIM, "").replace(RESET, ""))


def run_tests(selected, say):
    results = []
    for name, fn in selected:
        started = time.perf_counter()
        try:
            fn()
            ok, detail = True, ""
        except Exception as exc:  # noqa: BLE001 - report every failure, keep going
            ok, detail = False, f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=-3)}"
        took = time.perf_counter() - started
        results.append((name, ok, took, detail))
        say(f"  {GREEN + 'PASS' if ok else RED + 'FAIL'}{RESET}  {took:5.2f}s  {name}")
        if detail:
            say(DIM + detail + RESET)
    return results


def run_scenarios(selected, say):
    out = []
    for sc in sorted(selected, key=lambda s: s["number"]):
        rec = scenarios.Rec()
        error = ""
        try:
            sc["fn"](rec)
        except Exception as exc:  # noqa: BLE001
            error = f"{type(exc).__name__}: {exc}\n{traceback.format_exc(limit=-3)}"
        ok = not error and bool(rec.checks) and all(c for c, _ in rec.checks)
        out.append((sc, rec, ok, error))
        say(f"\nScenario {sc['number']}: {sc['title']}  {GREEN + 'PASS' if ok else RED + 'FAIL'}{RESET}")
        for passed, text in rec.checks:
            say(f"  {GREEN + '[x]' if passed else RED + '[ ]'}{RESET} {text}")
        if error:
            say(RED + error + RESET)
    return out


def versions():
    names = ["Flask", "Werkzeug", "Jinja2", "waitress", "cryptography", "argon2-cffi"]
    return ", ".join(f"{n} {metadata.version(n)}" for n in names)


def build_report(unit, scen, started):
    when = started.strftime("%Y-%m-%d %H:%M UTC")
    passed_scen = sum(1 for *_, ok, _ in scen if ok)
    passed_unit = sum(1 for _, ok, *_ in unit if ok)
    lines = [
        "# Security Testing Report (Part 3)", "",
        f"*Generated automatically by `./run.sh test` on {when}. Python {platform.python_version()} on {platform.system()}. "
        f"Libraries: {versions()}.*", "",
        "All attacks ran against **this application with controlled test accounts and data only** (throw-away installations in temporary folders). "
        "Every line under *Actual behaviour* is an executable assertion; *Evidence* is the verbatim output of the same run. "
        "Re-run the suite to regenerate this file and `09_test_evidence.txt`.", "",
        f"**Result: {passed_scen}/{len(scen)} adversarial scenarios and {passed_unit}/{len(unit)} supporting tests passed.**", "",
        "| # | Scenario | Result | Assertions |", "|---|---|---|---|",
    ]
    for sc, rec, ok, _ in scen:
        lines.append(f"| {sc['number']} | {sc['title']} | {'PASS' if ok else 'FAIL'} | {sum(c for c, _ in rec.checks)}/{len(rec.checks)} |")
    lines.append("")
    for sc, rec, ok, error in scen:
        lines += [f"## Scenario {sc['number']}: {sc['title']} ({'PASS' if ok else 'FAIL'})", "",
                  f"**Threat.** {sc['threat']}", "", f"**Asset targeted.** {sc['asset']}", "",
                  "**Steps followed in the controlled test**", ""]
        lines += [f"{i}. {s}" for i, s in enumerate(rec.steps, 1)]
        lines += ["", f"**Expected behaviour.** {sc['expected']}", "", "**Actual behaviour** (each item is an assertion in `tests/scenarios.py`)", ""]
        lines += [f"- [{'x' if c else ' '}] {t}" for c, t in rec.checks]
        if error:
            lines += ["", "```text", error, "```"]
        lines += ["", "**Evidence** (verbatim output of this run)", "", "```text", *rec.evidence, "```", "",
                  f"**Limitation discovered and how to address it.** {sc['limitation']}", ""]
    lines += ["## Supporting automated tests", "", "| Result | Test | Seconds |", "|---|---|---|"]
    lines += [f"| {'PASS' if ok else 'FAIL'} | {name} | {took:.2f} |" for name, ok, took, _ in unit]
    lines += ["", "## Screenshots", "",
              "Automated output cannot replace screenshots of the running UI. For the report, capture: (1) the 404 page a stranger sees in scenario 1, "
              "(2) the red integrity banner on a tampered document (scenario 4: edit a file in `data/blobs/` and open the document), "
              "(3) the Audit log page after `Verify chain integrity` shows TAMPERING DETECTED (scenario 7: edit `data/dms.sqlite3` with a SQLite browser), "
              "(4) the Security review page listing the triggered rules.", ""]
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python -m tests")
    parser.add_argument("--no-docs", action="store_true", help="do not rewrite docs/08 and docs/09")
    parser.add_argument("-k", default="", help="run only tests/scenarios whose name contains this text")
    args = parser.parse_args(argv)
    say = Transcript()
    started = datetime.datetime.now(datetime.timezone.utc)
    say(f"Secure DMS test suite - {started:%Y-%m-%d %H:%M UTC} - Python {platform.python_version()}")
    say(f"Libraries: {versions()}\n")
    tests = [t for t in helpers.TESTS if args.k.lower() in t[0].lower()]
    scens = [s for s in helpers.SCENARIOS if args.k.lower() in s["title"].lower()] if args.k else list(helpers.SCENARIOS)
    say(f"== {len(tests)} supporting tests ==")
    unit = run_tests(tests, say)
    say(f"\n== {len(scens)} adversarial scenarios (Part 3) ==")
    scen = run_scenarios(scens, say)
    failed = [n for n, ok, *_ in unit if not ok] + [f"scenario {s['number']}" for s, _, ok, _ in scen if not ok]
    say(f"\n{len([1 for _, ok, *_ in unit if ok])}/{len(unit)} supporting tests, {len([1 for *_, ok, _ in scen if ok])}/{len(scen)} scenarios passed.")
    say((GREEN + "ALL GREEN" if not failed else RED + "FAILURES: " + "; ".join(failed)) + RESET)
    if not args.no_docs and not args.k:
        DOCS.mkdir(exist_ok=True)
        (DOCS / "08_security_test_report.md").write_text(build_report(unit, scen, started), encoding="utf-8")
        evidence = ["Raw console output of `./run.sh test` (regenerated on every run).", "=" * 78, "", *say.lines, ""]
        for sc, rec, ok, _ in scen:
            evidence += ["", "=" * 78, f"SCENARIO {sc['number']}: {sc['title']} [{'PASS' if ok else 'FAIL'}]", "=" * 78, *rec.evidence]
        (DOCS / "09_test_evidence.txt").write_text("\n".join(evidence), encoding="utf-8")
        print(f"\nWrote {DOCS / '08_security_test_report.md'} and {DOCS / '09_test_evidence.txt'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
