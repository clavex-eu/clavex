#!/usr/bin/env python3
"""
conformance/update-badges-from-md.py

Reads the conformance summary table from CONFORMANCE.md (already committed to
the repo) and writes up-to-date shields.io endpoint JSON badge files.

Uses recorded suite results without running a conformance suite.

Usage:
    python3 conformance/update-badges-from-md.py [--md CONFORMANCE.md]
"""

import argparse
import json
import os
import re
import sys

# Each badge names its historical profile. Old and Final plans have separate aliases.
PER_PLAN_BADGES = (
    ("FAPI 2.0 baseline DPoP", "conformance-fapi-badge.json", ("clavex-fapi", "clavex-fapi-dpop")),
    ("FAPI 2.0 baseline JARM", "conformance-jarm-badge.json", ("clavex-fapi-jarm",)),
    ("FAPI 2.0 baseline mTLS", "conformance-mtls-badge.json", ("clavex-fapi-mtls",)),
    ("FAPI 2.0 Final DPoP", "conformance-fapi-final-dpop-badge.json", ("clavex-fapi-final-dpop",)),
    ("FAPI 2.0 Final mTLS", "conformance-fapi-final-mtls-badge.json", ("clavex-fapi-final-mtls",)),
    ("FAPI 2.0 Message Signing Final", "conformance-fapi-message-signing-final-badge.json", ("clavex-fapi-jarm-final",)),
    ("FAPI-CIBA Poll", "conformance-ciba-badge.json", ("clavex-fapi2-ciba-poll",)),
    ("HAIP configured SD-JWT issuer", "conformance-haip-badge.json", ("clavex-haip",)),
    ("OID4VCI issuer", "conformance-oid4vci-badge.json", ("clavex-oid4vci-issuer",)),
    ("OID4VP verifier", "conformance-oid4vp-badge.json", ("clavex-oid4vp-verifier",)),
    ("Federation OP (alpha suite)", "conformance-federation-badge.json", ("clavex-openid-federation-op",)),
)


def parse_conformance_md(path: str) -> dict[str, tuple[int, int, int]]:
    """Read the first profile table as one snapshot; never merge later tables."""
    results = {}
    columns = None
    with open(path, encoding="utf-8") as source:
        for line in source:
            if not line.lstrip().startswith("|"):
                if results:
                    break
                columns = None
                continue
            cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
            if cells[0] == "Plan":
                columns = cells
                continue
            if not columns or len(cells) != len(columns):
                continue
            label = cells[0]
            linked = re.search(r"\]\(#(clavex-[^)]+)\)", label)
            alias = linked.group(1) if linked else label.strip("`")
            if not alias.startswith("clavex-"):
                continue

            def number(name):
                return next((int(cell) for column, cell in zip(columns, cells)
                             if name.lower() in column.lower()), 0)

            total, passed, skipped = number("Tests"), number("Passed"), number("Skipped")
            if min(total, passed, skipped) < 0 or passed + skipped > total or alias in results:
                raise ValueError(f"Invalid or duplicate summary counts for {alias}")
            results[alias] = (passed, skipped, total)
    return results


def build_badge(label: str, passed: int, skipped: int, total: int) -> dict:
    message = f"{passed}/{total} automatic passes" if total else "not in snapshot"
    if skipped:
        message += f" · {skipped} skipped"
    return {"schemaVersion": 1, "label": label, "message": message, "color": "blue" if total else "lightgrey"}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--md",
        default=os.path.join(os.path.dirname(__file__), "..", "CONFORMANCE.md"),
        help="Path to CONFORMANCE.md (default: repo root)",
    )
    args = parser.parse_args()

    md_path = os.path.abspath(args.md)
    out_dir = os.path.dirname(md_path)  # same directory as CONFORMANCE.md (repo root)

    results = parse_conformance_md(md_path)
    if not results:
        print("ERROR: no conformance table rows found in CONFORMANCE.md — badges unchanged", file=sys.stderr)
        sys.exit(1)

    write_badges(results, out_dir)


def write_badges(results, out_dir):
    for label, badge_file, aliases in PER_PLAN_BADGES:
        counts = next((results[alias] for alias in aliases if alias in results), (0, 0, 0))
        write_badge(out_dir, badge_file, build_badge(label, *counts))

    recorded = tuple(map(sum, zip(*results.values())))
    write_badge(out_dir, "conformance-badge.json", build_badge("Suite snapshot", *recorded))


def write_badge(out_dir, filename, badge):
    with open(os.path.join(out_dir, filename), "w", encoding="utf-8") as target:
        json.dump(badge, target)
        target.write("\n")
    print(f"{filename}: {badge['label']} — {badge['message']}")


if __name__ == "__main__":
    main()
