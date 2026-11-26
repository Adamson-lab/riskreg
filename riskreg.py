#!/usr/bin/env python3
"""riskreg: turn multi-cloud security findings into a governed risk register."""
import argparse
import csv
import hashlib
import io
import json
import os
import re
import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from xml.sax.saxutils import escape

import yaml

ROOT = Path(__file__).resolve().parent
SEVERITIES = ("INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL")


class BadInput(Exception):
    """Input that must stop the run. Nothing is written when this is raised."""


# ---------------------------------------------------------------- adapters
def pick(obj, path, allowed=None, optional=False):
    cur = obj
    for key in path.split("."):
        if not isinstance(cur, dict) or key not in cur:
            if optional:
                return None
            raise BadInput(f"missing field '{path}'")
        cur = cur[key]
    if not isinstance(cur, str) or not cur:
        raise BadInput(f"field '{path}' must be a non-empty string")
    if allowed and cur not in allowed:
        raise BadInput(f"unknown value '{cur}' for '{path}'")
    return cur


def day(text):
    try:
        return date.fromisoformat(text[:10]).isoformat()
    except ValueError:
        raise BadInput(f"bad date '{text}'") from None


def moment(text):
    """Normalise a provider timestamp to UTC so same-day updates stay ordered."""
    try:
        stamp = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise BadInput(f"bad timestamp '{text}'") from None
    if stamp.tzinfo is None:
        raise BadInput(f"timestamp '{text}' has no time zone")
    return stamp.astimezone(timezone.utc).isoformat(timespec="microseconds")


def aws_adapter(doc, as_of):
    for f in rows(doc, "Findings"):
        compliance = pick(f, "Compliance.Status", {"PASSED", "FAILED", "WARNING", "NOT_AVAILABLE"}, True)
        workflow = pick(f, "Workflow.Status", {"NEW", "NOTIFIED", "RESOLVED", "SUPPRESSED"}, True) or "NEW"
        if pick(f, "RecordState", {"ACTIVE", "ARCHIVED"}, True) == "ARCHIVED":
            state = "unknown"          # archived is not proof of a fix
        elif compliance == "PASSED":
            state = "resolved"
        elif workflow == "SUPPRESSED":
            state = "suppressed"
        elif compliance in ("WARNING", "NOT_AVAILABLE"):
            state = "unknown"
        elif compliance is None and workflow == "RESOLVED":
            state = "resolved"
        else:
            state = "open"             # a FAILED check beats a human 'RESOLVED'
        resources = f.get("Resources")
        if not isinstance(resources, list) or not resources:
            raise BadInput("AWS finding has no Resources")
        for res in resources:
            yield {"cloud": "aws", "native_id": pick(f, "Id"), "control": pick(f, "GeneratorId"),
                   "title": pick(f, "Title"), "scope": "aws:" + pick(f, "AwsAccountId"),
                   "resource": pick(res, "Id"), "severity": pick(f, "Severity.Label", SEVERITIES),
                   "state": state, "observed": moment(pick(f, "UpdatedAt"))}


def azure_adapter(doc, as_of):
    for f in rows(doc, "value"):
        rid = pick(f, "properties.resourceDetails.id")
        match = re.match(r"/subscriptions/([^/]+)", rid, re.I)
        if not match:
            raise BadInput(f"cannot find a subscription in '{rid}'")
        code = pick(f, "properties.status.code", {"Healthy", "Unhealthy", "NotApplicable"})
        severity = pick(f, "properties.metadata.severity", {"Low", "Medium", "High"})
        yield {"cloud": "azure", "native_id": pick(f, "id"), "control": pick(f, "name"),
               "title": pick(f, "properties.displayName"), "scope": "azure:" + match.group(1).lower(),
               "resource": rid.lower(), "severity": severity.upper(),
               "state": {"Healthy": "resolved", "Unhealthy": "open", "NotApplicable": "unknown"}[code],
               "observed": as_of}       # this response shape carries no timestamp


def gcp_adapter(doc, as_of):
    for row in rows(doc, "listFindingsResults"):
        f = row.get("finding") if isinstance(row, dict) else None
        if not isinstance(f, dict):
            raise BadInput("GCP row has no 'finding'")
        state = pick(f, "state", {"ACTIVE", "INACTIVE"})
        muted = pick(f, "mute", optional=True) == "MUTED"
        resource = pick(f, "resourceName")
        project = pick(row, "resource.projectDisplayName")
        yield {"cloud": "gcp", "native_id": pick(f, "name"), "control": pick(f, "category"),
               "title": pick(f, "category"), "scope": "gcp:" + project, "resource": resource,
               "severity": pick(f, "severity", SEVERITIES[1:]),
               "state": "resolved" if state == "INACTIVE" else "suppressed" if muted else "open",
               "observed": moment(pick(f, "eventTime"))}


def rows(doc, key):
    if not isinstance(doc, dict) or not isinstance(doc.get(key), list):
        raise BadInput(f"expected a top-level list '{key}'")
    if doc.get("NextToken") or doc.get("nextLink") or doc.get("nextPageToken"):
        raise BadInput("export has a next-page token: it is incomplete")
    return doc[key]


ADAPTERS = {"aws.json": aws_adapter, "azure.json": azure_adapter, "gcp.json": gcp_adapter}


def read_snapshot(folder, as_of):
    folder = Path(folder)
    present = [n for n in ADAPTERS if (folder / n).is_file()]
    if not present:
        raise BadInput(f"no aws.json, azure.json or gcp.json in '{folder}'")
    out = {}
    for name in present:
        for item in ADAPTERS[name](load_json(folder / name), as_of):
            if item["observed"][:10] > as_of:
                raise BadInput(f"finding observed {item['observed']}, after --as-of {as_of}")
            key = digest([item["cloud"], item["native_id"], item["resource"]])[:16]
            if key in out and out[key] != item:
                raise BadInput(f"conflicting duplicate finding '{item['native_id']}'")
            out[key] = item
    return out


# ---------------------------------------------------------------- files
def load_json(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError) as exc:
        raise BadInput(f"cannot read {path}: {exc}") from None


def load_yaml(path):
    try:
        data = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise BadInput(f"cannot read {path}: {exc}") from None
    if not isinstance(data, dict):
        raise BadInput(f"{path} must contain a mapping")
    return data


def write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def load_config(folder):
    cfg = {n: load_yaml(Path(folder) / f"{n}.yaml") for n in ("policy", "catalog", "scopes")}
    for name, scope in cfg["scopes"]["scopes"].items():
        if scope.get("criticality") not in (1, 2, 3, 4, 5) or not isinstance(scope.get("internet_exposed"), bool):
            raise BadInput(f"scope '{name}' needs criticality 1-5 and internet_exposed true/false")
        if not scope.get("business_unit"):
            raise BadInput(f"scope '{name}' needs a business_unit")
    ids, claimed = set(), set()
    for sc in cfg["catalog"]["scenarios"]:
        if sc["id"] in ids:
            raise BadInput(f"duplicate scenario id '{sc['id']}'")
        ids.add(sc["id"])
        for cloud, controls in sc["controls"].items():
            for control in controls:
                if (cloud, control) in claimed:
                    raise BadInput(f"{cloud} control '{control}' is mapped twice")
                claimed.add((cloud, control))
    return cfg


# ---------------------------------------------------------------- register
def empty_register():
    return {"as_of": None, "findings": {}, "risks": {}, "history": []}


def state_hash(reg):
    return digest([reg["as_of"], reg["findings"], reg["risks"]])


def append_event(reg, as_of, risk, event, detail):
    prev = reg["history"][-1]["hash"] if reg["history"] else "0" * 64
    body = {"seq": len(reg["history"]) + 1, "as_of": as_of, "risk": risk,
            "event": event, "detail": detail, "prev": prev}
    reg["history"].append(dict(body, hash=digest(body)))


def verify(reg, expect_head=None):
    prev = "0" * 64
    for i, entry in enumerate(reg["history"], 1):
        body = {k: v for k, v in entry.items() if k != "hash"}
        if entry["seq"] != i or entry["prev"] != prev or digest(body) != entry["hash"]:
            return f"history broken at event {i}"
        prev = entry["hash"]
    commits = [e for e in reg["history"] if e["event"] == "COMMIT"]
    if reg["history"] and (not commits or commits[-1] != reg["history"][-1]):
        return "history does not end with a commit"
    if commits and commits[-1]["detail"] != state_hash(reg):
        return "register contents differ from the last commit"
    if not commits and (reg["findings"] or reg["risks"]):
        return "register has data but no history"
    if expect_head and expect_head != prev:
        return "head hash differs from the externally saved value"
    return None


def classify(finding, catalog):
    for sc in catalog["scenarios"]:
        if finding["control"] in sc["controls"].get(finding["cloud"], []):
            return sc["id"]
    return None


def rating(score, policy):
    for name, floor in policy["ratings"]:
        if score >= floor:
            return name
    raise BadInput("policy ratings must end with a floor of 1 or lower")


def score(members, scope_ids, cfg, as_of):
    """Explainable ordinal score. members are the not-yet-resolved findings."""
    policy, scopes = cfg["policy"], cfg["scopes"]["scopes"]
    worst = max((f["severity"] for f in members), key=SEVERITIES.index)
    base = policy["severity_likelihood"][worst]
    exposed = any(scopes.get(f["scope"], {}).get("internet_exposed", True) for f in members)
    breadth = len({f["resource"] for f in members}) >= policy["breadth_threshold"]
    likelihood = min(5, base + int(exposed) + int(breadth))
    impact = max(scopes.get(f["scope"], {}).get("criticality", 5) for f in members)
    # A compensating control counts only if EVERY affected scope has a live one.
    credit = min(
        sum(1 for c in scopes.get(s, {}).get("compensating_controls", [])
            if c.get("evidence") and str(c["valid_until"]) >= as_of)
        for s in scope_ids)
    credit = min(credit, policy["max_control_credit"])
    residual_l = max(1, likelihood - credit)
    return {"severity": worst, "base": base, "exposure": int(exposed), "breadth": int(breadth),
            "likelihood": likelihood, "impact": impact, "assessed": likelihood * impact,
            "control_credit": credit, "residual_likelihood": residual_l,
            "residual": residual_l * impact}


def exception_status(exc, risk, cfg, as_of):
    """Return None if the exception is currently valid, else why not."""
    policy = cfg["policy"]
    need = ("scenario", "business_unit", "requested_by", "approved_by", "starts", "expires",
            "reason", "max_residual", "resources")
    missing = [k for k in need if not exc.get(k)]
    if missing:
        return f"missing {', '.join(missing)}"
    if exc["requested_by"].strip().lower() == exc["approved_by"].strip().lower():
        return "requester cannot approve their own exception"
    if exc["approved_by"] not in policy["approvers"].get(risk["rating"], []):
        return f"{exc['approved_by']} may not approve a {risk['rating']} risk"
    starts, expires = str(exc["starts"]), str(exc["expires"])
    if as_of < starts:
        return "not started"
    if as_of > expires:
        return "expired"
    if (date.fromisoformat(expires) - date.fromisoformat(starts)).days > policy["max_exception_days"][risk["rating"]]:
        return f"longer than policy allows for {risk['rating']}"
    if risk["score"]["residual"] > exc["max_residual"]:
        return "risk worsened beyond the accepted score"
    if set(risk["open_resources"]) - set(exc["resources"]):
        return "new resources are affected that were never accepted"
    return None


def ingest(reg, snapshot, cfg, exceptions, as_of):
    problem = verify(reg)
    if problem:
        raise BadInput(f"refusing to write: {problem}")
    if reg["as_of"] and as_of < reg["as_of"]:
        raise BadInput(f"--as-of {as_of} is older than the register ({reg['as_of']})")
    new = json.loads(json.dumps(reg))
    before = state_hash(reg)

    for key, item in snapshot.items():
        old = new["findings"].get(key)
        if old and item["observed"] < old["observed"]:
            continue                      # late, out-of-order delivery
        if old and all(old[k] == item[k] for k in item if k != "observed"):
            item = dict(item, observed=max(old["observed"], item["observed"]))
        new["findings"][key] = dict(item, first_seen=old["first_seen"] if old else as_of, last_seen=as_of)

    groups = {}
    for key, f in new["findings"].items():
        scenario = classify(f, cfg["catalog"])
        if scenario is None:
            continue
        unit = cfg["scopes"]["scopes"].get(f["scope"], {}).get("business_unit", "UNASSIGNED")
        groups.setdefault((scenario, unit), []).append(key)

    scenarios = {s["id"]: s for s in cfg["catalog"]["scenarios"]}
    seen_ids = set()
    for (scenario, unit), keys in sorted(groups.items()):
        rid = "RSK-" + digest([scenario, unit])[:8].upper()
        seen_ids.add(rid)
        old = new["risks"].get(rid)
        if old and set(old["finding_keys"]) - set(keys):
            raise BadInput(f"config change would move findings out of {rid}; migrate mappings explicitly")
        members = [new["findings"][k] for k in sorted(keys)]
        live = [f for f in members if f["state"] in ("open", "suppressed")]
        unknown = [f for f in members if f["state"] == "unknown"]
        if not live and not unknown and not old:
            continue
        sc = scenarios[scenario]
        owners = cfg["scopes"]["owners"]
        risk = {"id": rid, "scenario": scenario, "business_unit": unit, "title": sc["title"],
                "category": sc["category"], "response": sc["response"],
                "owner": owners.get(unit, "UNASSIGNED"), "finding_keys": sorted(keys),
                "open_resources": sorted({f["resource"] for f in live}),
                "unknown_count": len(unknown),
                "suppressed_count": sum(f["state"] == "suppressed" for f in live),
                "stale_count": sum((date.fromisoformat(as_of) - date.fromisoformat(f["last_seen"])).days
                                   > cfg["policy"]["stale_after_days"] for f in live + unknown),
                "opened": old["opened"] if old else as_of, "due": old.get("due") if old else None,
                "exception_note": None}
        if live or unknown:
            # Unknown evidence still counts: it can never lower a score.
            affected = live + unknown
            risk["score"] = score(affected, sorted({f["scope"] for f in affected}), cfg, as_of)
            risk["rating"] = rating(risk["score"]["residual"], cfg["policy"])
            risk["above_appetite"] = risk["score"]["residual"] > cfg["policy"]["appetite"]
            risk["status"] = "OPEN" if live else "VERIFY"
            if old and old["status"] == "CLOSED":
                risk["opened"], risk["due"] = as_of, None
            sla = cfg["policy"]["sla_days"][risk["rating"]]
            candidate = (date.fromisoformat(as_of) + timedelta(days=sla)).isoformat()
            risk["due"] = min(risk["due"] or candidate, candidate)   # never extends
            for exc in exceptions:
                if (exc.get("scenario"), exc.get("business_unit")) != (scenario, unit):
                    continue
                why = exception_status(exc, risk, cfg, as_of)
                if why is None and not unknown:
                    risk["status"], risk["exception_note"] = "ACCEPTED", f"until {exc['expires']}"
                    break
                risk["exception_note"] = why or "evidence is unknown"
            risk["overdue"] = risk["status"] != "ACCEPTED" and as_of > risk["due"]
        else:
            risk.update(status="CLOSED", score=old["score"], rating=old["rating"],
                        above_appetite=False, overdue=False)
        new["risks"][rid] = risk

        if not old:
            append_event(new, as_of, rid, "OPENED", f"{risk['rating']} residual={risk['score']['residual']}")
        else:
            if old["status"] != risk["status"]:
                name = "REOPENED" if old["status"] == "CLOSED" else "STATUS"
                append_event(new, as_of, rid, name, f"{old['status']} -> {risk['status']}")
            if old["score"]["residual"] != risk["score"]["residual"]:
                append_event(new, as_of, rid, "RESCORED",
                             f"residual {old['score']['residual']} -> {risk['score']['residual']}")
            if risk["overdue"] and not old["overdue"]:
                append_event(new, as_of, rid, "OVERDUE", f"due {risk['due']}")

    orphaned = sorted(set(new["risks"]) - seen_ids)
    if orphaned:
        raise BadInput(f"config change would orphan {', '.join(orphaned)}; "
                       "migrate scope or catalog mappings explicitly")
    new["as_of"] = as_of
    # A replay of identical evidence on the same day changes nothing.
    if state_hash(new) != before:
        append_event(new, as_of, "-", "COMMIT", state_hash(new))
    return new


def gate(reg, cfg, today=None):
    problems = []
    if today:
        age = (date.fromisoformat(today) - date.fromisoformat(reg["as_of"])).days
        if age < 0 or age > cfg["policy"]["max_register_age_days"]:
            problems.append(f"OLDDATA   register is as of {reg['as_of']}, {age} day(s) before {today}")
    for key, f in sorted(reg["findings"].items()):
        if f["state"] != "resolved" and classify(f, cfg["catalog"]) is None:
            problems.append(f"UNMAPPED  {f['cloud']} control '{f['control']}' has no risk scenario")
    for rid, r in sorted(reg["risks"].items()):
        if r["status"] == "CLOSED":
            continue
        if r["owner"] == "UNASSIGNED":
            problems.append(f"UNOWNED   {rid} {r['title']}")
        if r["above_appetite"] and r["status"] != "ACCEPTED" and r["overdue"]:
            problems.append(f"BREACH    {rid} {r['business_unit']}: {r['rating']} overdue since {r['due']}")
        if r["stale_count"]:
            problems.append(f"STALE     {rid} {r['business_unit']}: {r['stale_count']} finding(s) not re-observed")
    return problems


# ---------------------------------------------------------------- reports
def safe_cell(value):
    text = str(value)
    return "'" + text if text.lstrip().startswith(("=", "+", "-", "@")) or text[:1] in "\t\r" else text


def to_csv(reg):
    """Columns follow the notional register in NIST IR 8286 Rev. 1, plus extras."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["ID", "Priority", "Risk Description", "Risk Category", "Likelihood", "Impact",
                "Exposure Rating", "Risk Response Type", "Risk Response Cost",
                "Risk Response Description", "Risk Owner", "Status",
                "Business Unit", "Due", "Overdue", "Open Resources"])
    for i, r in enumerate(ranked(reg), 1):
        s = r["score"]
        w.writerow(map(safe_cell, [
            r["id"], i, r["title"], r["category"], s["residual_likelihood"], s["impact"],
            f"{s['residual']} {r['rating']}", "Accept" if r["status"] == "ACCEPTED" else "Mitigate",
            "NOT ESTIMATED", r["response"], r["owner"], r["status"], r["business_unit"],
            r["due"], r["overdue"], len(r["open_resources"])]))
    return buf.getvalue()


def ranked(reg):
    return sorted(reg["risks"].values(),
                  key=lambda r: (r["status"] == "CLOSED", -r["score"]["residual"], r["id"]))


def heatmap(reg, policy):
    o = ['<svg xmlns="http://www.w3.org/2000/svg" width="720" height="560" viewBox="0 0 720 560" '
         'font-family="Segoe UI,Arial,sans-serif" font-size="13">',
         '<rect width="720" height="560" fill="#ffffff"/>',
         f'<text x="20" y="30" font-size="18" font-weight="bold" fill="#111827">Residual risk heatmap, as of {reg["as_of"]}</text>']
    cells = {}
    for r in ranked(reg):
        if r["status"] != "CLOSED":
            cells.setdefault((r["score"]["residual_likelihood"], r["score"]["impact"]), []).append(r)
    for lik in range(1, 6):
        for imp in range(1, 6):
            x, y = 80 + (imp - 1) * 124, 50 + (5 - lik) * 90
            product = lik * imp
            fill = {"Critical": "#fecaca", "High": "#fed7aa", "Medium": "#fef08a"}.get(rating(product, policy), "#dcfce7")
            o.append(f'<rect x="{x}" y="{y}" width="120" height="86" fill="{fill}"/>')
            found = cells.get((lik, imp), [])
            for n, r in enumerate(found[:4]):
                mark = " [A]" if r["status"] == "ACCEPTED" else " !" if r["overdue"] else ""
                o.append(f'<text x="{x + 6}" y="{y + 18 + n * 18}" fill="#111827">{escape(r["business_unit"][:12] + mark)}</text>')
            if len(found) > 4:
                o.append(f'<text x="{x + 6}" y="{y + 82}" fill="#111827">+{len(found) - 4} more</text>')
        o.append(f'<text x="58" y="{98 + (5 - lik) * 90}" fill="#111827">{lik}</text>')
    for imp in range(1, 6):
        o.append(f'<text x="{136 + (imp - 1) * 124}" y="518" fill="#111827">{imp}</text>')
    o += ['<text x="360" y="545" fill="#111827">Impact</text>',
          '<text x="24" y="300" fill="#111827" transform="rotate(-90 24 300)">Likelihood</text>',
          '<text x="480" y="545" fill="#475569">! overdue   [A] accepted</text>', "</svg>"]
    return "\n".join(o) + "\n"


def table(reg):
    lines = [f"{'ID':12} {'UNIT':10} {'STATUS':8} {'RATING':8} {'RES':>3} {'DUE':10} FLAGS     TITLE"]
    for r in ranked(reg):
        flags = "OVERDUE" if r["overdue"] else "-"
        lines.append(f"{r['id']:12} {r['business_unit']:10} {r['status']:8} {r['rating']:8} "
                     f"{r['score']['residual']:>3} {r['due']:10} {flags:9} {r['title']}")
    return "\n".join(lines)


def explain(reg, rid):
    if rid not in reg["risks"]:
        raise BadInput(f"no risk '{rid}'")
    r = reg["risks"][rid]
    s = r["score"]
    out = [f"{rid}  {r['title']}  [{r['business_unit']}]",
           f"status      {r['status']} (owner: {r['owner']})",
           f"likelihood  min(5, severity {s['severity']}={s['base']} + exposed {s['exposure']} + breadth {s['breadth']}) = {s['likelihood']}",
           f"assessed    {s['likelihood']} x impact {s['impact']} = {s['assessed']}",
           f"residual    max(1, {s['likelihood']} - controls {s['control_credit']}) x {s['impact']} = {s['residual']} {r['rating']}",
           f"evidence    open resources={len(r['open_resources'])} suppressed={r['suppressed_count']} "
           f"unknown={r['unknown_count']} stale={r['stale_count']}",
           f"exception   {r['exception_note'] or 'none'}"]
    if r["status"] == "CLOSED":
        out.append("note        closed: the score shown is the last one before closure")
    for key in r["finding_keys"]:
        f = reg["findings"][key]
        out.append(f"  {f['cloud']:5} {f['state']:10} last_seen={f['last_seen']} {f['resource']}")
    return "\n".join(out)


# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog="riskreg", description=__doc__)
    ap.add_argument("--register", default=".lab/register.json")
    ap.add_argument("--config", default=ROOT / "config")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("ingest")
    p.add_argument("snapshot")
    p.add_argument("--as-of", required=True)
    p.add_argument("--exceptions")
    sub.add_parser("reset")
    sub.add_parser("list")
    sub.add_parser("gate").add_argument("--today")
    sub.add_parser("history")
    sub.add_parser("explain").add_argument("risk_id")
    sub.add_parser("verify").add_argument("--expect-head")
    sub.add_parser("report").add_argument("--out", default=".lab/report")
    args = ap.parse_args(argv)
    # Exit codes: 0 ok, 1 gate or integrity failure, 2 bad input.
    try:
        path = Path(args.register)
        if args.cmd == "reset":
            if path.is_file():
                if set(load_json(path)) != set(empty_register()):
                    raise BadInput(f"{path} is not a riskreg register; not deleting it")
                path.unlink()
            print("register reset")
            return 0
        if args.cmd != "ingest" and not path.is_file():
            raise BadInput(f"no register at {path}; run ingest first")
        reg = load_json(path) if path.is_file() else empty_register()
        if args.cmd == "verify":
            problem = verify(reg, args.expect_head)
            head = reg["history"][-1]["hash"] if reg["history"] else "-"
            print(f"FAIL: {problem}" if problem else f"OK: {len(reg['history'])} events, head {head}")
            return int(bool(problem))
        if args.cmd != "ingest":
            problem = verify(reg)
            if problem:
                print(f"FAIL: {problem}")
                return 1
        cfg = load_config(args.config)
        if args.cmd == "ingest":
            as_of = day(args.as_of)
            exc_path = args.exceptions or Path(args.config) / "exceptions.yaml"
            exceptions = load_yaml(exc_path).get("exceptions") or []
            snapshot = read_snapshot(args.snapshot, as_of)
            updated = ingest(reg, snapshot, cfg, exceptions, as_of)
            added = len(updated["history"]) - len(reg["history"])
            write(path, json.dumps(updated, indent=1, sort_keys=True) + "\n")
            print(f"ingested {len(snapshot)} finding rows as of {as_of}: "
                  f"{len(updated['risks'])} risks, {added} new history events")
        elif args.cmd == "list":
            print(table(reg))
        elif args.cmd == "explain":
            print(explain(reg, args.risk_id))
        elif args.cmd == "history":
            for e in reg["history"]:
                if e["event"] != "COMMIT":
                    print(f"{e['seq']:>3} {e['as_of']} {e['risk']} {e['event']:9} {e['detail']}")
        elif args.cmd == "gate":
            problems = gate(reg, cfg, day(args.today) if args.today else None)
            print("\n".join(problems + [f"GATE {'FAIL' if problems else 'PASS'}: {len(problems)} problem(s)"]))
            return int(bool(problems))
        elif args.cmd == "report":
            out = Path(args.out)
            write(out / "register.csv", to_csv(reg))
            write(out / "heatmap.svg", heatmap(reg, cfg["policy"]))
            print("wrote register.csv and heatmap.svg")
        return 0
    except BadInput as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except (KeyError, TypeError, ValueError, AttributeError, OSError) as exc:
        print(f"error: malformed configuration, register or input ({type(exc).__name__}: {exc})", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
