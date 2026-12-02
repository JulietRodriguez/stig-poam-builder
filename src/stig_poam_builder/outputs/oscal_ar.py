"""OSCAL 1.1.2 Assessment Results (JSON): the checklist and scan review itself.

The POA&M lists what is wrong. The Assessment Results record what was checked
and what was found, open or not, so other tools can trace each POA&M item back
to the assessment finding it came from.

What goes in:

    observation  - one per check: the STIG rule or ACAS plugin, the hosts
    finding      - one per check, targeting the control statement its CCIs map to:
                   "not-satisfied" if the check is open on any host,
                   "satisfied" if every host that ran it reported Not a Finding

Open checks use the same observation and finding UUIDs as the OSCAL POA&M from
the same run, so a POA&M item's related-findings and related-observations point
at these findings. Not Applicable and Not Reviewed checks are counted in the
result's remarks but don't produce findings (unless --include-not-reviewed made
Not Reviewed checks POA&M items, in which case they are open findings here too).

ACAS scans only report vulnerabilities, so they only add not-satisfied findings.
"""

from __future__ import annotations

import json
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .. import __version__
from ..cci import control_sort_key
from ..models import Asset, Finding, Status
from ..poam import BuildResult, map_controls
from .oscal import (
    OSCAL_VERSION,
    UUID_RE,
    _inventory_item,
    _iso,
    _line,
    _prop,
    _uuid,
    open_finding,
    open_observation,
    statement_id,
)

NO_ASSESSMENT_PLAN = "#no-assessment-plan"


def control_id(control: str) -> str:
    """'AC-17(2)' -> 'ac-17.2' (NIST 800-53 Rev 5 OSCAL catalog control IDs)."""
    return statement_id(control).removesuffix("_smt")


def _passing_checks(result: BuildResult) -> tuple[list[list[Finding]], int]:
    """Checks every host reported as Not a Finding, grouped like POA&M items.

    Returns (groups, mixed): ``mixed`` counts checks that passed on some hosts
    but are open on others; those are reported once, as not satisfied.
    """
    open_keys = {(i.kind.lower(), i.check_id) for i in result.items}
    groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for f in result.findings:
        if f.status is Status.NOT_A_FINDING:
            groups[f.dedupe_key].append(f)
    mixed = sum(1 for k in groups if k in open_keys)
    passing = [g for k, g in sorted(groups.items()) if k not in open_keys]
    return passing, mixed


def build_oscal_ar(
    result: BuildResult,
    system_name: str = "Example System",
    generated_at: datetime | None = None,
    assessment_plan: str = NO_ASSESSMENT_PLAN,
) -> dict[str, Any]:
    generated_at = generated_at or datetime.now(UTC)
    sys_key = system_name.strip() or "Example System"
    as_of = result.as_of.isoformat()
    passing, mixed = _passing_checks(result)

    assets: dict[str, Asset] = {}
    for item in result.items:
        for a in item.assets:
            assets.setdefault(a.key, a)
    for group in passing:
        for f in group:
            assets.setdefault(f.asset.key, f.asset)
    asset_uuid = {k: _uuid(sys_key, "asset", k) for k in assets}

    observations: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    reviewed: set[str] = set()

    for item in result.items:
        observations.append(open_observation(sys_key, item, as_of, generated_at, asset_uuid))
        findings.append(open_finding(sys_key, item, as_of))
        reviewed.update(item.controls)

    for group in passing:
        first = group[0]
        controls: list[str] = []
        basis = ""
        for f in group:
            mapped, b, _ = map_controls(f, result.catalog, result.rules)
            for c in mapped:
                if c not in controls:
                    controls.append(c)
            basis = basis or b
        reviewed.update(controls)
        kind, check = first.dedupe_key
        obs_uuid = _uuid(sys_key, "observation-pass", kind, check, as_of)
        hosts = sorted({f.asset.key for f in group})
        observations.append(
            {
                "uuid": obs_uuid,
                "title": _line(f"{check}: {first.title}"),
                "description": f"STIG checklist review reported this check as Not a Finding on "
                f"{len(hosts)} device(s).",
                "props": [
                    _prop(
                        "security-checks",
                        "; ".join(v for v in (check, first.rule_id, first.stig_id) if v),
                    )
                ],
                "methods": ["TEST"],
                "types": ["control-objective"],
                "subjects": [
                    {"subject-uuid": asset_uuid[h], "type": "inventory-item"} for h in hosts
                ],
                "collected": _iso(generated_at),
            }
        )
        findings.append(
            {
                "uuid": _uuid(sys_key, "finding-pass", kind, check),
                "title": _line(f"{controls[0]} satisfied: {check}"),
                "description": f"Check reported as Not a Finding; mapped to {controls[0]} "
                f"({basis}).",
                "target": {
                    "type": "statement-id",
                    "target-id": statement_id(controls[0]),
                    "status": {"state": "satisfied"},
                },
                "related-observations": [{"observation-uuid": obs_uuid}],
            }
        )

    counts = {s: sum(1 for f in result.findings if f.status is s) for s in Status}
    nr_note = (
        " (Not Reviewed checks are open findings here because of --include-not-reviewed)"
        if result.rules.include_not_reviewed
        else ""
    )
    remarks = (
        f"Check results read: {counts[Status.OPEN]} Open, "
        f"{counts[Status.NOT_A_FINDING]} Not a Finding, "
        f"{counts[Status.NOT_APPLICABLE]} Not Applicable, "
        f"{counts[Status.NOT_REVIEWED]} Not Reviewed (per host). "
        f"Not Applicable and Not Reviewed checks produce no finding{nr_note}. "
        f"{mixed} check(s) passed on some hosts and were open on others; each is reported once, "
        "as not satisfied. Start and end are the as-of date: checklists don't record when each "
        "check was reviewed."
    )
    files = len({f.source_file for f in result.findings})
    review = {
        "uuid": _uuid(sys_key, "result", as_of),
        "title": "STIG checklist and ACAS scan review",
        "description": f"Results read from {files} checklist and scan files.",
        "start": f"{as_of}T00:00:00Z",
        "end": f"{as_of}T23:59:59Z",
        **(
            {
                "local-definitions": {
                    "inventory-items": [
                        _inventory_item(sys_key, a) for _, a in sorted(assets.items())
                    ]
                }
            }
            if assets
            else {}
        ),
        "reviewed-controls": {
            "control-selections": [
                {
                    "description": "Controls the reviewed checks map to (STIG CCIs; ACAS "
                    f"findings use the configured default control, {result.rules.acas_control}).",
                    **(
                        {
                            "include-controls": [
                                {"control-id": control_id(c)}
                                for c in sorted(reviewed, key=control_sort_key)
                            ]
                        }
                        if reviewed
                        else {}
                    ),
                }
            ]
        },
        **({"observations": observations} if observations else {}),
        **({"findings": findings} if findings else {}),
        "remarks": remarks,
    }
    return {
        "assessment-results": {
            "uuid": _uuid(sys_key, "assessment-results", as_of),
            "metadata": {
                "title": _line(f"Assessment Results: STIG and ACAS review, {sys_key}"),
                "last-modified": _iso(generated_at),
                "version": as_of,
                "oscal-version": OSCAL_VERSION,
                "props": [_prop("generator", f"stig-poam-builder {__version__}")],
                "remarks": "Generated from STIG checklists and ACAS scan results. Open checks "
                "share observation and finding UUIDs with the OSCAL POA&M from the same run.",
            },
            "import-ap": {"href": assessment_plan},
            "results": [review],
        }
    }


def validate_ar_structure(doc: dict[str, Any]) -> list[str]:
    """Checks JSON Schema can't do: UUIDs well formed and unique, references resolve."""
    errors: list[str] = []
    root = doc.get("assessment-results")
    if not isinstance(root, dict):
        return ["missing assessment-results root"]
    for key in ("uuid", "metadata", "import-ap", "results"):
        if key not in root:
            errors.append(f"missing required '{key}'")
    if root.get("metadata", {}).get("oscal-version") != OSCAL_VERSION:
        errors.append(f"oscal-version is not {OSCAL_VERSION}")
    seen: set[str] = set()

    def check_uuid(value: Any, where: str) -> None:
        if not isinstance(value, str) or not UUID_RE.match(value):
            errors.append(f"{where}: invalid uuid {value!r}")
        elif value in seen:
            errors.append(f"{where}: duplicate uuid {value}")
        else:
            seen.add(value)

    check_uuid(root.get("uuid"), "root")
    for res in root.get("results", []):
        check_uuid(res.get("uuid"), "result")
        inventory = res.get("local-definitions", {}).get("inventory-items", [])
        for i in inventory:
            check_uuid(i.get("uuid"), "inventory-item")
        inv = {i.get("uuid") for i in inventory}
        obs = {o.get("uuid") for o in res.get("observations", [])}
        for o in res.get("observations", []):
            check_uuid(o.get("uuid"), "observation")
            for s in o.get("subjects", []):
                if s.get("subject-uuid") not in inv:
                    errors.append(f"observation {o.get('uuid')}: unknown subject {s}")
        for f in res.get("findings", []):
            check_uuid(f.get("uuid"), "finding")
            if f.get("target", {}).get("status", {}).get("state") not in (
                "satisfied",
                "not-satisfied",
            ):
                errors.append(f"finding {f.get('uuid')}: bad target status")
            for ro in f.get("related-observations", []):
                if ro.get("observation-uuid") not in obs:
                    errors.append(f"finding {f.get('uuid')}: unknown observation-uuid")
    return errors


def write_oscal_ar(
    result: BuildResult,
    path: str | Path,
    system_name: str = "Example System",
    generated_at: datetime | None = None,
    assessment_plan: str = NO_ASSESSMENT_PLAN,
) -> Path:
    path = Path(path)
    doc = build_oscal_ar(result, system_name, generated_at, assessment_plan)
    problems = validate_ar_structure(doc)
    if problems:  # pragma: no cover - would mean a bug in build_oscal_ar
        raise ValueError("generated OSCAL failed structural checks: " + "; ".join(problems))
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path
