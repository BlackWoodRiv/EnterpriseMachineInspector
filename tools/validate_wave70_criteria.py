"""Reconcile the Wave 70 table with the current ledger without changing either."""
from pathlib import Path
import re
import sys

from generate_project_status import LEDGERS, module_names, parse_ledger


BASELINE_TOTAL = 232
BASELINE_OPEN = 61
QUALITY_GATES = 9
TASK_ROW = re.compile(r"^\|\s*W70-([^|]+?)\s*\|\s*(.*?)\s*$", re.MULTILINE)
CRITERION_CELL = re.compile(r"^\[(\d{2}\.\d+)\]\(project-status\.md#module-(\d{2})\): ([^|]+?)\s*\|")
VERIFIED_TASK = re.compile(r"^\| ([A-Z0-9-]+) \| Verified(?: \([^|()]*\))? \|", re.MULTILINE)


def validate(plan, modules, status):
    criteria = {f"{module_id}.{index}": (title, evidence)
                for module_id, _, _, items in modules
                for index, (title, evidence) in enumerate(items, start=1)}
    if len(criteria) != BASELINE_TOTAL:
        raise ValueError(f"Expected {BASELINE_TOTAL} ledger criteria, found {len(criteria)}")

    tasks = set()
    mapping = {}
    seen_criteria = set()
    for number_text, rest in TASK_ROW.findall(plan):
        if not re.fullmatch(r"[0-9]{2}", number_text):
            raise ValueError(f"Invalid Wave 70 task number: {number_text!r}")
        number = int(number_text)
        if number in tasks:
            raise ValueError(f"Duplicate Wave 70 task: {number_text}")
        tasks.add(number)
        if number < 1 or number > BASELINE_OPEN + QUALITY_GATES:
            raise ValueError(f"Unexpected Wave 70 task: {number_text}")
        match = CRITERION_CELL.match(rest)
        if number > BASELINE_OPEN:
            if "project-status.md#module-" in rest or re.match(r"^\[\d{2}\.\d+\]", rest):
                raise ValueError(f"Quality gate W70-{number:02} cannot map a criterion")
            continue
        if not match:
            raise ValueError(f"Criterion reference missing or malformed for W70-{number:02}")
        criterion, module_link, title = match.groups()
        if criterion.split(".")[0] != module_link:
            raise ValueError(f"Wrong module link for criterion {criterion}")
        if criterion not in criteria:
            raise ValueError(f"Unknown criterion {criterion}")
        if criterion in seen_criteria:
            raise ValueError(f"Duplicate criterion mapping: {criterion}")
        if title != criteria[criterion][0]:
            raise ValueError(f"Criterion text differs from ledger: {criterion}")
        mapping[number] = criterion
        seen_criteria.add(criterion)

    expected_tasks = set(range(1, BASELINE_OPEN + QUALITY_GATES + 1))
    if tasks != expected_tasks:
        missing = ", ".join(f"W70-{number:02}" for number in sorted(expected_tasks - tasks))
        raise ValueError(f"Missing Wave 70 tasks: {missing}")
    open_criteria = {key for key, (_, evidence) in criteria.items() if evidence is None}
    unmapped = open_criteria - seen_criteria
    if unmapped:
        raise ValueError("Unmapped open criteria: " + ", ".join(sorted(unmapped)))

    verified = set(VERIFIED_TASK.findall(status))
    credits = [(number, criteria[criterion][1]) for number, criterion in sorted(mapping.items())
               if criteria[criterion][1] is not None]
    unverified = [(number, evidence) for number, evidence in credits if evidence not in verified]
    if unverified:
        missing = ", ".join(f"W70-{number:02} ({evidence})" for number, evidence in unverified)
        raise ValueError("Mapped criteria lack a verified development status row: " + missing)

    return len(criteria) - len(open_criteria), len(criteria), len(open_criteria), len(credits)


def main():
    root = Path(__file__).resolve().parents[1]
    app = root / "src" / "EMI.Application"

    def read(path):
        return path.read_text(encoding="utf-8")

    try:
        modules = parse_ledger([read(app / filename) for filename in LEDGERS], module_names(read(app / "Catalog.cs")))
        done, total, remaining, closed_mapped = validate(
            read(root / "docs" / "remaining-criteria-wave-70.md"), modules, read(root / "DEVELOPMENT-STATUS.md"))
    except (OSError, ValueError) as error:
        print(f"Wave 70 audit failed: {error}", file=sys.stderr)
        return 1
    print(f"{done}/{total} implementation criteria; {remaining} open criteria mapped once; "
          f"{closed_mapped}/{BASELINE_OPEN} Wave 70 criteria tracked as verified; {QUALITY_GATES} non-credit gates.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
