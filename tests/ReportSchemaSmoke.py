"""Check the report writer's output against the independently published schema."""
import json
import sys
from copy import deepcopy
from pathlib import Path

from jsonschema import Draft202012Validator


def verify(summary_path):
    schema_path = Path(__file__).resolve().parents[1] / "schemas" / "summary-0.1.0.schema.json"
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    report = json.loads(summary_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    validator = Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
    validator.validate(report)

    if report["status"] != "Partial" or not report["runs"][0]["result"]["observations"]:
        raise AssertionError("Expected the synthetic report with collector observations and partial coverage.")

    def reject(description, change, error_path, keyword):
        invalid = deepcopy(report)
        change(invalid)
        if not any(tuple(error.path) == error_path and error.validator == keyword
                   for error in validator.iter_errors(invalid)):
            raise AssertionError(f"Schema accepted {description} or reported it at the wrong path.")

    reject("a different schema version", lambda doc: doc.update(schemaVersion="9.0.0"), ("schemaVersion",), "const")
    reject("an unknown status", lambda doc: doc.update(status="Unknown"), ("status",), "enum")
    reject("an invalid UUID", lambda doc: doc.update(scanId="not-a-uuid"), ("scanId",), "format")
    reject("an invalid UTC observation time",
           lambda doc: doc["runs"][0]["result"]["observations"][0].update(observedAtUtc="2026-02-31T12:00:00Z"),
           ("runs", 0, "result", "observations", 0, "observedAtUtc"), "format")
    reject("an object in a scalar observation",
           lambda doc: doc["runs"][0]["result"]["observations"][0].update(value={"unexpected": True}),
           ("runs", 0, "result", "observations", 0, "value"), "type")
    print("Generated JSON matches the Draft 2020-12 schema; all five malformed variants were rejected.")


if __name__ == "__main__":
    verify(Path(sys.argv[1]))
