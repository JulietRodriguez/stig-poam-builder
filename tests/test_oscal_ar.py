import json
import os
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from stig_poam_builder.config import load_rules
from stig_poam_builder.models import Asset, Cat, Finding, SourceType, Status
from stig_poam_builder.outputs import (
    build_oscal_ar,
    build_oscal_poam,
    validate_ar_structure,
    write_oscal_ar,
)
from stig_poam_builder.outputs.oscal_ar import NO_ASSESSMENT_PLAN, control_id
from stig_poam_builder.poam import build_poam

from .conftest import AS_OF, ROOT

GEN_AT = datetime(2026, 11, 17, 12, 0, tzinfo=UTC)


def _f(check, host, status, ccis=("CCI-000048",), source=SourceType.CKL, cat=Cat.CAT_II):
    return Finding(
        source_type=source,
        source_file=f"{host}.ckl",
        asset=Asset(hostname=host),
        check_id=check,
        title=f"Rule {check}",
        status=status,
        cat=cat,
        ccis=list(ccis),
    )


def _results(doc):
    return doc["assessment-results"]["results"][0]


@pytest.mark.parametrize(
    ("control", "expected"),
    [("AC-2", "ac-2"), ("AC-17(2)", "ac-17.2"), ("IA-5(1)", "ia-5.1"), ("SI-2", "si-2")],
)
def test_control_id(control, expected):
    assert control_id(control) == expected


def test_sample_ar_is_structurally_valid(result):
    doc = build_oscal_ar(result, "Demo", GEN_AT)
    assert validate_ar_structure(doc) == []
    root = doc["assessment-results"]
    assert root["metadata"]["oscal-version"] == "1.1.2"
    assert root["import-ap"]["href"] == NO_ASSESSMENT_PLAN
    res = _results(doc)
    assert res["start"] == "2026-11-17T00:00:00Z" and res["end"] == "2026-11-17T23:59:59Z"
    assert len(res["findings"]) == len(result.items) == 15
    assert {f["target"]["status"]["state"] for f in res["findings"]} == {"not-satisfied"}
    assert len(res["local-definitions"]["inventory-items"]) == 3
    assert "26 Open, 7 Not a Finding, 2 Not Applicable, 3 Not Reviewed" in res["remarks"]
    assert "6 check(s) passed on some hosts" in res["remarks"]


def test_open_checks_share_uuids_with_the_poam(result):
    ar = _results(build_oscal_ar(result, "Demo", GEN_AT))
    poam = build_oscal_poam(result, "Demo", GEN_AT)["plan-of-action-and-milestones"]
    ar_obs = {o["uuid"]: o for o in ar["observations"]}
    ar_findings = {f["uuid"]: f for f in ar["findings"]}
    for item in poam["poam-items"]:
        fu = item["related-findings"][0]["finding-uuid"]
        ou = item["related-observations"][0]["observation-uuid"]
        assert fu in ar_findings and ou in ar_obs
    for o in poam["observations"]:
        assert ar_obs[o["uuid"]] == o
    for f in poam["findings"]:
        same = {k: v for k, v in f.items() if k != "related-risks"}
        assert ar_findings[f["uuid"]] == same


def test_reviewed_controls_cover_every_mapped_control(result):
    res = _results(build_oscal_ar(result, "Demo", GEN_AT))
    ids = [
        c["control-id"]
        for c in res["reviewed-controls"]["control-selections"][0]["include-controls"]
    ]
    expected = {control_id(c) for item in result.items for c in item.controls}
    assert set(ids) == expected
    assert "ac-17.2" in ids and "sc-13" in ids  # V-900007 maps to both


def test_passing_check_becomes_satisfied_finding(catalog):
    findings = [
        _f("V-1", "h1", Status.NOT_A_FINDING),
        _f("V-1", "h2", Status.NOT_A_FINDING),
        _f("V-2", "h1", Status.OPEN, ccis=("CCI-000044",)),
        _f("V-3", "h1", Status.NOT_APPLICABLE),
        _f("V-4", "h2", Status.NOT_REVIEWED),
    ]
    result = build_poam(findings, catalog, load_rules(), AS_OF)
    doc = build_oscal_ar(result, "Demo", GEN_AT)
    assert validate_ar_structure(doc) == []
    res = _results(doc)
    states = {f["title"]: f["target"]["status"]["state"] for f in res["findings"]}
    assert states == {
        "AC-8 satisfied: V-1": "satisfied",
        "AC-7 not satisfied: V-2": "not-satisfied",
    }
    passing = next(o for o in res["observations"] if o["title"].startswith("V-1"))
    assert passing["types"] == ["control-objective"] and len(passing["subjects"]) == 2
    assert "on 2 device(s)" in passing["description"]
    ids = [
        c["control-id"]
        for c in res["reviewed-controls"]["control-selections"][0]["include-controls"]
    ]
    assert ids == ["ac-7", "ac-8"]
    assert "1 Not Applicable, 1 Not Reviewed" in res["remarks"]
    assert "0 check(s) passed on some hosts" in res["remarks"]


def test_mixed_check_is_reported_once_as_not_satisfied(catalog):
    findings = [_f("V-1", "h1", Status.OPEN), _f("V-1", "h2", Status.NOT_A_FINDING)]
    res = _results(
        build_oscal_ar(build_poam(findings, catalog, load_rules(), AS_OF), "Demo", GEN_AT)
    )
    assert [f["target"]["status"]["state"] for f in res["findings"]] == ["not-satisfied"]
    assert "1 check(s) passed on some hosts" in res["remarks"]


def test_not_reviewed_included_when_rules_say_so(catalog):
    rules = load_rules()
    rules.include_not_reviewed = True
    result = build_poam([_f("V-4", "h2", Status.NOT_REVIEWED)], catalog, rules, AS_OF)
    res = _results(build_oscal_ar(result, "Demo", GEN_AT))
    assert [f["target"]["status"]["state"] for f in res["findings"]] == ["not-satisfied"]
    assert "because of --include-not-reviewed" in res["remarks"]


def test_empty_review_is_valid():
    doc = build_oscal_ar(build_poam([], None, load_rules(), AS_OF), generated_at=GEN_AT)
    assert validate_ar_structure(doc) == []
    res = _results(doc)
    assert "findings" not in res and "observations" not in res
    assert "include-controls" not in res["reviewed-controls"]["control-selections"][0]
    assert "local-definitions" not in res


def test_validate_ar_structure_catches_problems(result):
    doc = build_oscal_ar(result, "Demo", GEN_AT)
    res = _results(doc)
    res["findings"][0]["related-observations"] = [{"observation-uuid": "nope"}]
    res["findings"][1]["uuid"] = res["findings"][2]["uuid"]
    res["findings"][3]["target"]["status"]["state"] = "open"
    res["observations"][0]["subjects"][0]["subject-uuid"] = "x"
    doc["assessment-results"]["metadata"]["oscal-version"] = "1.0.0"
    del doc["assessment-results"]["import-ap"]
    joined = " | ".join(validate_ar_structure(doc))
    for text in ("unknown observation-uuid", "duplicate uuid", "bad target status", "unknown subject",
                 "oscal-version", "missing required 'import-ap'"):  # fmt: skip
        assert text in joined
    assert validate_ar_structure({}) == ["missing assessment-results root"]


def test_write_oscal_ar(result, tmp_path):
    path = write_oscal_ar(result, tmp_path / "ar.json", "Demo", GEN_AT, assessment_plan="ap.json")
    doc = json.loads(path.read_text())
    assert validate_ar_structure(doc) == []
    assert doc["assessment-results"]["import-ap"]["href"] == "ap.json"


def _schema_path() -> Path | None:
    env = os.environ.get("OSCAL_AR_SCHEMA")
    candidates = [Path(env)] if env else []
    candidates.append(ROOT / "schemas" / "oscal_assessment-results_schema.json")
    return next((p for p in candidates if p.is_file()), None)


@pytest.mark.skipif(
    _schema_path() is None, reason="OSCAL Assessment Results JSON schema not downloaded"
)
def test_ar_valid_against_official_schema(result, catalog, tmp_path):
    sys.path.insert(0, str(ROOT / "tools"))
    from validate_oscal import validate

    good = write_oscal_ar(result, tmp_path / "good.json", "Demo", GEN_AT)
    assert validate(_schema_path(), good) == []
    passing = build_poam([_f("V-1", "h1", Status.NOT_A_FINDING)], catalog, load_rules(), AS_OF)
    assert (
        validate(_schema_path(), write_oscal_ar(passing, tmp_path / "pass.json", "Demo", GEN_AT))
        == []
    )

    doc = json.loads(good.read_text())
    _results(doc)["findings"][0]["target"]["status"]["state"] = "open"
    del doc["assessment-results"]["metadata"]["title"]
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(doc))
    assert len(validate(_schema_path(), bad)) >= 2
