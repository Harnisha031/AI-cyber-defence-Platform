"""
forensics.py
------------
Captures evidence for an incident, computes a SHA-256 hash for chain-of-custody
integrity, and generates a human-readable incident/forensic report.
"""
import hashlib
import json
import datetime
import os

EVIDENCE_DIR = "evidence"


def _hash_bundle(bundle: dict) -> str:
    encoded = json.dumps(bundle, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def capture_evidence(incident: dict, related_events: list) -> dict:
    """Snapshots the incident + related raw events into a hashed evidence file."""
    os.makedirs(EVIDENCE_DIR, exist_ok=True)

    bundle = {
        "incident_id": incident["incident_id"],
        "category": incident["category"],
        "severity": incident["severity"],
        "captured_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "related_events": related_events,
    }
    evidence_hash = _hash_bundle(bundle)
    bundle["sha256"] = evidence_hash

    filepath = os.path.join(EVIDENCE_DIR, f"evidence_{incident['incident_id']}.json")
    with open(filepath, "w") as f:
        json.dump(bundle, f, indent=2)

    return {"filepath": filepath, "sha256": evidence_hash}


def generate_report(incident: dict, actions_taken: list, evidence_meta: dict) -> str:
    """Generates a Markdown incident report — the deliverable for an investigator."""
    os.makedirs(EVIDENCE_DIR, exist_ok=True)
    report_path = os.path.join(EVIDENCE_DIR, f"report_{incident['incident_id']}.md")

    lines = [
        f"# Incident Report — {incident['incident_id']}",
        "",
        f"**Category:** {incident['category']}  ",
        f"**Severity:** {incident['severity']}/10  ",
        f"**Source:** {incident.get('source', 'unknown')}  ",
        f"**Detected at:** {incident.get('detected_at')}  ",
        "",
        "## Detection Basis",
        f"- Triggered rules: {incident.get('triggered_rules', [])}",
        f"- ML anomaly score: {incident.get('ml_anomaly_score')}",
        f"- ML classification: {incident.get('ml_classification')}",
        "",
        "## Automated Response Actions Taken",
    ]
    for a in actions_taken:
        lines.append(f"- `{a['action']}` — {a['description']} (status: {a['status']}, at {a['timestamp']})")

    lines += [
        "",
        "## Evidence",
        f"- Evidence bundle: `{evidence_meta['filepath']}`",
        f"- SHA-256 (chain of custody): `{evidence_meta['sha256']}`",
        "",
        "## Recommended Remediation",
        "- Review the source IP / account for further malicious activity.",
        "- Confirm automated containment action was effective.",
        "- Update detection rules if this represents a novel pattern.",
    ]

    with open(report_path, "w") as f:
        f.write("\n".join(lines))

    return report_path
