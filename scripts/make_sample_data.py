#!/usr/bin/env python3
"""Rebuild the SYNTHETIC snapshots in data/. No real accounts or findings."""
import json
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
SUB = "00000000-0000-0000-0000-000000000001"


def aws(account, gen, resource, sev, when, compliance="FAILED", workflow="NEW"):
    return {"Id": f"sample-finding/{account}/{gen}", "GeneratorId": gen, "AwsAccountId": account,
            "Title": f"SYNTHETIC {gen}", "Severity": {"Label": sev}, "Resources": [{"Id": resource}],
            "Compliance": {"Status": compliance}, "Workflow": {"Status": workflow},
            "RecordState": "ACTIVE", "UpdatedAt": when + "T06:00:00Z"}


def azure(name, resource, sev, code):
    rid = f"/subscriptions/{SUB}/resourceGroups/rg-sample/providers/{resource}"
    return {"id": f"{rid}/providers/Microsoft.Security/assessments/{name}", "name": name,
            "properties": {"displayName": f"SYNTHETIC {name}", "status": {"code": code},
                           "metadata": {"severity": sev},
                           "resourceDetails": {"source": "Azure", "id": rid}}}


def gcp(project, category, resource, sev, when, state="ACTIVE", mute="UNMUTED"):
    return {"finding": {"name": f"organizations/0/sources/0/findings/{project}-{category}".lower(),
                        "category": category, "resourceName": resource, "severity": sev,
                        "state": state, "mute": mute, "eventTime": when + "T06:00:00Z"},
            "resource": {"projectDisplayName": project}}


S3 = "arn:aws:s3:::sample-payments-exports"
IAM = "arn:aws:iam::222222222222:user/sample-admin"
BLOB = "Microsoft.Storage/storageAccounts/samplepayments"
GCS = "//storage.googleapis.com/sample-payments-dropbox"
FW = "//compute.googleapis.com/projects/sample-platform/global/firewalls/vendor-ssh"
FW2 = "//compute.googleapis.com/projects/sample-platform/global/firewalls/debug-ssh"


def snapshot(folder, a=None, z=None, g=None):
    out = DATA / folder
    out.mkdir(parents=True, exist_ok=True)
    for name, key, rows in (("aws.json", "Findings", a), ("azure.json", "value", z),
                            ("gcp.json", "listFindingsResults", g)):
        if rows is not None:
            (out / name).write_text(json.dumps({key: rows}, indent=2) + "\n", encoding="utf-8", newline="\n")


d = "2026-10-01"
snapshot("day01",
         a=[aws("111111111111", "sample/s3-public", S3, "CRITICAL", d),
            aws("222222222222", "sample/iam-mfa", IAM, "HIGH", d)],
         z=[azure("sample-storage-public", BLOB, "High", "Unhealthy")],
         g=[gcp("sample-payments", "PUBLIC_BUCKET_ACL", GCS, "HIGH", d),
            gcp("sample-platform", "OPEN_SSH_PORT", FW, "HIGH", d)])
d = "2026-10-08"
snapshot("day08",
         a=[aws("111111111111", "sample/s3-public", S3, "CRITICAL", d, workflow="SUPPRESSED"),
            aws("222222222222", "sample/iam-mfa", IAM, "HIGH", d, "PASSED", "RESOLVED")],
         z=[azure("sample-storage-public", BLOB, "High", "Unhealthy")],
         g=[gcp("sample-payments", "PUBLIC_BUCKET_ACL", GCS, "HIGH", d, "INACTIVE"),
            gcp("sample-platform", "OPEN_SSH_PORT", FW, "HIGH", d)])
d = "2026-10-20"
# The Azure export is deliberately missing: absence must not close anything.
snapshot("day20",
         a=[aws("222222222222", "sample/iam-mfa", IAM, "HIGH", d)],
         g=[gcp("sample-platform", "OPEN_SSH_PORT", FW, "HIGH", d)])
d = "2026-11-05"
snapshot("day36", g=[gcp("sample-platform", "OPEN_SSH_PORT", FW, "HIGH", d)])
d = "2026-10-21"
row = gcp("sample-platform", "OPEN_SSH_PORT", FW2, "HIGH", d)
row["finding"]["name"] += "-debug"
snapshot("drill-new-resource", g=[row])
snapshot("drill-unmapped", g=[gcp("sample-unknown", "BRAND_NEW_DETECTOR", "//sample/thing", "CRITICAL", d),
                              gcp("sample-unknown", "PUBLIC_BUCKET_ACL", "//storage.googleapis.com/mystery", "HIGH", d)])
bad = gcp("sample-platform", "OPEN_SSH_PORT", FW, "SEVERE", d)
snapshot("drill-bad-input", g=[bad])
print("sample data written")
