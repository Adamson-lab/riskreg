import copy
import csv
import io
import json
import random

import pytest

import riskreg as rr

CFG = rr.load_config(rr.ROOT / "config")
EXC = rr.load_yaml(rr.ROOT / "config/exceptions.yaml")["exceptions"]


def snap(name, as_of):
    return rr.read_snapshot(rr.ROOT / "data" / name, as_of)


def run(*steps, exceptions=EXC, cfg=CFG):
    reg = rr.empty_register()
    for name, as_of in steps:
        reg = rr.ingest(reg, snap(name, as_of), cfg, exceptions, as_of)
    return reg


def risk(reg, unit):
    return next(r for r in reg["risks"].values() if r["business_unit"] == unit)


D1, D8 = ("day01", "2026-10-01"), ("day08", "2026-10-08")
D20, D36 = ("day20", "2026-10-20"), ("day36", "2026-11-05")


def finding(**kw):
    base = {"cloud": "gcp", "native_id": "n", "control": "OPEN_SSH_PORT", "title": "t",
            "scope": "gcp:sample-platform", "resource": "r1", "severity": "HIGH",
            "state": "open", "observed": "2026-10-01T00:00:00.000000+00:00"}
    return dict(base, **kw)


def test_many_clouds_roll_up_to_one_risk():
    reg = run(D1)
    assert len(reg["risks"]) == 3
    assert len(risk(reg, "payments")["finding_keys"]) == 3
    assert rr.verify(reg) is None


def test_replay_is_idempotent():
    reg = run(D1)
    assert rr.ingest(reg, snap(*D1), CFG, EXC, D1[1]) == reg


def test_input_register_is_not_mutated():
    reg = run(D1)
    before = copy.deepcopy(reg)
    rr.ingest(reg, snap(*D8), CFG, EXC, D8[1])
    assert reg == before


def test_full_lifecycle():
    assert risk(run(D1, D8), "analytics")["status"] == "CLOSED"
    assert risk(run(D1, D8, D20), "analytics")["status"] == "OPEN"
    assert risk(run(D1, D8), "platform")["status"] == "ACCEPTED"
    end = risk(run(D1, D8, D20, D36), "platform")
    assert (end["status"], end["overdue"], end["exception_note"]) == ("OPEN", True, "expired")


def test_suppression_and_missing_export_do_not_close():
    r = risk(run(D1, D8, D20), "payments")
    assert r["status"] == "OPEN" and r["suppressed_count"] == 1 and len(r["open_resources"]) == 2


def test_new_resource_voids_exception():
    reg = run(D1, D8, D20, ("drill-new-resource", "2026-10-21"))
    r = risk(reg, "platform")
    assert r["status"] == "OPEN" and "never accepted" in r["exception_note"]


@pytest.mark.parametrize("change,why", [
    ({"approved_by": "platform-director"}, "own exception"),
    ({"approved_by": "security-lead"}, "may not approve"),
    ({"expires": "2026-12-31"}, "longer than"),
    ({"max_residual": 9}, "worsened"),
    ({"resources": []}, "missing"),
    ({"starts": "2026-10-09"}, "not started"),
])
def test_bad_exceptions_are_refused(change, why):
    r = risk(run(D1, D8, exceptions=[dict(EXC[0], **change)]), "platform")
    assert r["status"] == "OPEN" and why in r["exception_note"]


def test_unknown_evidence_never_lowers_or_closes():
    reg = rr.ingest(rr.empty_register(), {"a": finding()}, CFG, [], "2026-10-01")
    out = rr.ingest(reg, {"a": finding(state="unknown", observed="2026-10-02T00:00:00.000000+00:00")},
                    CFG, EXC, "2026-10-08")
    r = risk(out, "platform")
    assert r["status"] == "VERIFY" and r["score"]["residual"] == 16


def test_same_day_out_of_order_delivery_is_ignored():
    newer = finding(observed="2026-10-01T09:00:00.000000+00:00")
    older = finding(state="resolved", observed="2026-10-01T08:00:00.000000+00:00")
    reg = rr.ingest(rr.empty_register(), {"a": newer}, CFG, [], "2026-10-01")
    assert rr.ingest(reg, {"a": older}, CFG, [], "2026-10-01")["findings"]["a"]["state"] == "open"


def test_due_date_never_extends_when_rating_drops():
    two = {"a": finding(severity="CRITICAL"), "b": finding(native_id="m", resource="r2", severity="LOW")}
    reg = rr.ingest(rr.empty_register(), two, CFG, [], "2026-10-01")
    due = risk(reg, "platform")["due"]
    fixed = {"a": finding(severity="CRITICAL", state="resolved", observed="2026-10-02T00:00:00.000000+00:00")}
    r = risk(rr.ingest(reg, fixed, CFG, [], "2026-10-02"), "platform")
    assert r["rating"] == "Medium" and r["due"] == due


def test_older_as_of_is_refused():
    with pytest.raises(rr.BadInput, match="older"):
        rr.ingest(run(D8), snap(*D1), CFG, EXC, D1[1])


def test_compensating_control_needs_evidence_validity_and_full_coverage():
    cfg = copy.deepcopy(CFG)
    control = {"name": "x", "evidence": "TICKET-1", "valid_until": "2026-12-31"}
    cfg["scopes"]["scopes"]["gcp:sample-platform"]["compensating_controls"] = [control]
    assert risk(run(D1, cfg=cfg), "platform")["score"]["residual"] == 12
    assert risk(run(D1, cfg=cfg), "payments")["score"]["control_credit"] == 0
    control["valid_until"] = "2026-09-30"
    assert risk(run(D1, cfg=cfg), "platform")["score"]["residual"] == 16


def test_mapping_change_cannot_silently_close():
    cfg = copy.deepcopy(CFG)
    cfg["catalog"]["scenarios"][0]["controls"]["aws"] = []
    reg = run(D1)
    with pytest.raises(rr.BadInput, match="mapping"):
        rr.ingest(reg, snap(*D8), cfg, EXC, D8[1])


def test_unmapped_and_unknown_scope_fail_the_gate():
    reg = run(("drill-unmapped", "2026-10-21"), exceptions=[])
    text = "\n".join(rr.gate(reg, CFG))
    assert "UNMAPPED" in text and "UNOWNED" in text
    r = risk(reg, "UNASSIGNED")
    assert r["score"]["impact"] == 5 and r["score"]["exposure"] == 1


def test_stale_and_old_register_fail_the_gate():
    reg = run(D1, D8, D20, D36)
    assert any(p.startswith("STALE") for p in rr.gate(reg, CFG))
    assert any(p.startswith("OLDDATA") for p in rr.gate(run(D1), CFG, "2026-10-09"))


def test_bad_input_is_rejected():
    with pytest.raises(rr.BadInput, match="SEVERE"):
        snap("drill-bad-input", "2026-10-21")
    with pytest.raises(rr.BadInput, match="after --as-of"):
        snap("day08", "2026-10-01")


@pytest.mark.parametrize("name,doc", [
    ("aws.json", {"Findings": [], "NextToken": "x"}),
    ("azure.json", {"value": [], "nextLink": "x"}),
    ("gcp.json", {"listFindingsResults": [], "nextPageToken": "x"}),
    ("aws.json", {"oops": []}),
    ("aws.json", {"Findings": [{}]}),
])
def test_incomplete_or_malformed_exports(tmp_path, name, doc):
    (tmp_path / name).write_text(json.dumps(doc))
    with pytest.raises(rr.BadInput):
        rr.read_snapshot(tmp_path, "2026-10-01")


@pytest.mark.parametrize("compliance,workflow,record,state", [
    ("FAILED", "RESOLVED", "ACTIVE", "open"), ("PASSED", "RESOLVED", "ACTIVE", "resolved"),
    ("FAILED", "SUPPRESSED", "ACTIVE", "suppressed"), ("FAILED", "NEW", "ARCHIVED", "unknown"),
    ("PASSED", "NEW", "ARCHIVED", "unknown"), ("WARNING", "NEW", "ACTIVE", "unknown"),
    (None, "RESOLVED", "ACTIVE", "resolved"), (None, "NEW", "ACTIVE", "open"),
])
def test_aws_state_table(compliance, workflow, record, state):
    doc = json.loads((rr.ROOT / "data/day01/aws.json").read_text())
    f = doc["Findings"][0]
    f.update(Workflow={"Status": workflow}, RecordState=record)
    if compliance:
        f["Compliance"] = {"Status": compliance}
    else:
        del f["Compliance"]
    assert next(rr.aws_adapter({"Findings": [f]}, "2026-10-01"))["state"] == state


def test_tampering_is_detected_and_anchor_catches_rechain():
    reg = run(D1)
    head = reg["history"][-1]["hash"]
    bad = copy.deepcopy(reg)
    next(iter(bad["risks"].values()))["status"] = "CLOSED"
    assert "differ" in rr.verify(bad)
    with pytest.raises(rr.BadInput, match="refusing"):
        rr.ingest(bad, snap(*D8), CFG, EXC, D8[1])
    events, bad["history"] = bad["history"], []
    events[-1]["detail"] = rr.state_hash(bad)
    for e in events:
        rr.append_event(bad, e["as_of"], e["risk"], e["event"], e["detail"])
    assert rr.verify(bad) is None
    assert "externally" in rr.verify(bad, head)


@pytest.mark.parametrize("text", ["=1+1", "+x", "-x", "@x", "  =x", "\tx"])
def test_csv_formula_neutralised(text):
    assert rr.safe_cell(text).startswith("'")


def test_csv_shape():
    table = list(csv.reader(io.StringIO(rr.to_csv(run(D1)))))
    assert len(table) == 4 and all(len(row) == 16 for row in table)


def test_random_sequences_never_close_with_unresolved_evidence():
    rng = random.Random(24)
    for _ in range(300):
        reg = rr.empty_register()
        for n in range(1, 9):
            batch = {f"k{i}": finding(native_id=str(i), resource=f"r{i}",
                                      state=rng.choice(["open", "resolved", "suppressed", "unknown"]),
                                      observed=f"2026-10-0{n}T00:00:00.000000+00:00")
                     for i in range(4) if rng.random() < 0.5}
            reg = rr.ingest(reg, batch, CFG, EXC, f"2026-10-0{n}")
            for r in reg["risks"].values():
                states = {reg["findings"][k]["state"] for k in r["finding_keys"]}
                assert (r["status"] == "CLOSED") == (states == {"resolved"})
            assert rr.verify(reg) is None


def test_failed_run_writes_nothing(tmp_path):
    target = tmp_path / "r.json"
    rc = rr.main(["--register", str(target), "ingest", str(rr.ROOT / "data/drill-bad-input"), "--as-of", "2026-10-21"])
    assert rc == 2 and not target.exists()


def test_reset_refuses_to_delete_other_files(tmp_path):
    other = tmp_path / "x.json"
    other.write_text('{"a": 1}')
    assert rr.main(["--register", str(other), "reset"]) == 2 and other.exists()
