"""Generate the public status snapshot from the same ledger as the console menu."""

import argparse
import hashlib
from collections import Counter
from datetime import date
import json
from pathlib import Path
import re

STRING = r'"(?:[^"\\]|\\.)*"'
MODULE = re.compile(r'^\s*new\("(\d{2})", ModulePlatformValidation\.(\w+),\s*$')
CRITERION = re.compile(r'^\s*new\((' + STRING + r')(?:,\s*(' + STRING + r'))?\)(?:\),?|,)?\s*$')
VALIDATION = {
    "NotVerified": "Not verified",
    "PortableFixtures": "Portable fixtures",
    "WindowsPartial": "Scoped Windows",
    "WindowsComplete": "Complete Windows",
}
LEDGERS = ("ModuleProgressCriteria01To20.cs", "ModuleProgressCriteria21To40.cs")


def module_names(source):
    section = re.search(r"\bstring\[\]\s+Names\s*=\s*\[(.*?)\];", source, re.S)
    if not section:
        raise ValueError("Missing canonical module names")
    return [json.loads(token) for token in re.findall(STRING, section[1])]


def parse_ledger(sources, names):
    modules = []
    for source in sources:
        current = None
        for line in source.splitlines():
            if match := MODULE.match(line):
                module_id, scope = match.groups()
                if scope not in VALIDATION:
                    raise ValueError("Unrecognized verification scope")
                current = (module_id, scope, [])
                modules.append(current)
            elif re.match(r'^\s*new\(', line):
                match = CRITERION.match(line)
                if current is None or not match:
                    raise ValueError("Unrecognized module criterion")
                title = json.loads(match[1])
                evidence = None if match[2] is None else json.loads(match[2])
                if not title.strip() or (evidence is not None and not re.fullmatch(r"[A-Z0-9-]+", evidence)):
                    raise ValueError("Invalid criterion or evidence identifier")
                current[2].append((title, evidence))
    expected = [f"{i:02}" for i in range(1, 41)]
    if len(names) != 40 or [item[0] for item in modules] != expected or any(not item[2] for item in modules):
        raise ValueError("Catalog and ledger must contain forty ordered nonempty modules")
    return [(module_id, name, scope, criteria) for (module_id, scope, criteria), name in zip(modules, names)]


def escape_cell(value):
    return value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "&#124;")


def render_status(modules, source_commit, as_of):
    if source_commit is None:
        canonical = json.dumps(modules, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        snapshot = f"Ledger snapshot **{as_of} UTC** · SHA-256 `{hashlib.sha256(canonical).hexdigest()}`"
    else:
        snapshot = (f"Evidence snapshot: **{as_of} UTC** at [{source_commit[:8]}]"
                    f"(https://github.com/BlackWoodRiv/EnterpriseMachineInspector/commit/{source_commit}).")
    totals = Counter()
    coverage = Counter()
    module_states = Counter()
    rows = []
    for module_id, name, scope, criteria in modules:
        delivered = sum(evidence is not None for _, evidence in criteria)
        count = len(criteria)
        state = "Not started" if delivered == 0 else "Complete" if delivered == count else "Partial"
        totals.update(done=delivered, total=count)
        coverage[scope] += 1
        module_states[state] += 1
        rows.append(f"| {module_id} | [{escape_cell(name)}](#module-{module_id}) | "
                    f"{delivered}/{count} ({100 * delivered // count}%) | {state} | {VALIDATION[scope]} |")
    ratio = 100 * totals["done"] / totals["total"]
    lines = [
        "# Project status",
        "",
        snapshot,
        "",
        f"**Implementation coverage: {totals['done']}/{totals['total']} criteria ({ratio:.1f}%).**",
        f"Modules: {module_states['Complete']} complete, {module_states['Partial']} partial, "
        f"{module_states['Not started']} not started, out of 40.",
        f"Platform evidence: {coverage['WindowsComplete']} full Windows, {coverage['WindowsPartial']} scoped Windows, "
        f"{coverage['PortableFixtures']} portable fixtures, {coverage['NotVerified']} not verified.",
        "",
        "This is the ratio of evidenced implementation criteria to all criteria in the console ledger, "
        "not a time estimate, release score, or claim that all 40 modules can scan live systems. "
        "Per-module percentages are rounded down to match the console. An absent evidence key means "
        "the criterion remains open; a green smoke test does not close an entire module.",
        "",
        "Sources: [Master Plan](../EMI-MASTER-PLAN-v1.0.0.md), "
        "[open tasks, blockers and exact verification](../DEVELOPMENT-STATUS.md#parallel-implementation-queue), "
        "[hosted verification and remaining release gates](module-validation-evidence.md), and "
        "[CI workflow audit](ci-workflow-audit.md).",
        "",
        "## Roadmap at a glance",
        "",
        "| Plan phases | In use now | Still open |",
        "| --- | --- | --- |",
        "| P00–P02: planning, foundation, execution | Master Plan, modular CLI, private output, scope preview and selected consent/ACL checks | Remaining permission matrix, resource budgets and security acceptance |",
        "| P03–P07: local inventory and processes | Selected Windows, hardware, volume, network, software, service and process metadata | Broader device/storage, local identity, network policy and timed performance coverage |",
        "| P08–P13: application, diagnostics and analysis | Safe normalized fixture analyses and selected live local collectors | Live IIS/database adapters and authorization, broader diagnostics and enterprise acceptance |",
        "| P14: reports and comparison | Offline HTML, versioned JSON, limited CSV/text/NDJSON/XLSX exports, integrity and stable-field comparison | Broader snapshot and export interoperability; desktop Excel and assistive-technology checks |",
        "| P15: enterprise release | Hosted package smoke and candidate evidence helpers | Full Windows/privilege matrix, performance, signing, release/operator acceptance |",
        "",
        "## Module progress",
        "",
        "| ID | Module | Criteria | Implementation | Platform evidence |",
        "| --- | --- | ---: | --- | --- |",
        *rows,
        "",
        "## Criteria by module",
        "",
    ]
    for module_id, name, scope, criteria in modules:
        lines.extend([f'### Module {module_id}', "", f"**{name}** · {VALIDATION[scope]}", ""])
        for title, evidence in criteria:
            lines.append(f"- {'Delivered (' + evidence + ')' if evidence else 'Open'}: {title}")
        lines.append("")
    lines.extend(["## Updating this page", "",
                  "For an atomic code and docs change, fingerprint the ledger and regenerate the page. "
                  "Use the same UTC date for verification. A separate verified source commit can be "
                  "referenced with `--source-commit`.", "",
                  "```bash",
                  'python3 tools/generate_project_status.py --as-of "$(date -u +%F)"',
                  'python3 tools/generate_project_status.py --as-of "$(date -u +%F)" --check',
                  "```", ""])
    return "\n".join(lines)


def snapshot_matches(page, modules):
    """Check all rows and provenance without requiring the original command line."""
    lines = page.splitlines()
    if len(lines) < 3:
        return False
    header = lines[2]
    stamp = re.search(r"([0-9]{4}-[0-9]{2}-[0-9]{2}) UTC", header)
    if not stamp:
        return False
    try:
        day = date.fromisoformat(stamp[1])
    except ValueError:
        return False
    commit = re.search(r"/commit/([a-f0-9]{40})", header)
    return page == render_status(modules, commit[1] if commit else None, day)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-commit", help="Optional verified SHA. Otherwise fingerprint the canonical ledger.")
    parser.add_argument("--as-of", required=True, type=date.fromisoformat, help="UTC evidence date")
    parser.add_argument("--check", action="store_true", help="Fail if the current page differs")
    args = parser.parse_args()
    if args.source_commit is not None and not re.fullmatch(r"[a-f0-9]{40}", args.source_commit):
        parser.error("Expected a complete lowercase Git commit SHA")
    root = Path(__file__).resolve().parents[1]
    app = root / "src" / "EMI.Application"
    read = lambda path: path.read_text(encoding="utf-8")
    modules = parse_ledger([read(app / filename) for filename in LEDGERS], module_names(read(app / "Catalog.cs")))
    page = root / "docs" / "project-status.md"
    desired = render_status(modules, args.source_commit, args.as_of)
    if args.check:
        return 0 if page.is_file() and read(page) == desired else 1
    page.write_text(desired, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
