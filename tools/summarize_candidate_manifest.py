"""Summarize bounded candidate checksum manifest metadata from stdin.

This does not read candidate artifacts, recompute checksums, or establish trust.
"""

import argparse
import json
import sys

from candidate_checksums import read_manifest


def summarize_manifest(stream):
    artifacts = read_manifest(stream)["artifacts"]
    sizes = [entry["size"] for entry in artifacts]
    return {"artifact_count": len(sizes), "total_bytes": sum(sizes), "largest_bytes": max(sizes)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    try:
        summary = summarize_manifest(sys.stdin.buffer)
    except (OSError, ValueError, RecursionError):
        print("Invalid, unsupported, or oversized checksum manifest.", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
