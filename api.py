"""
api.py
------
FastAPI service exposing the detection + response + forensics pipeline over
HTTP, so a React/web dashboard (or Postman/curl) can drive it in real time.

Run:  uvicorn api:app --reload --port 8000
Then: POST /ingest with a JSON event -> returns detection verdict, and
      triggers response + forensics automatically if it's an incident.

Note: requires `pip install fastapi uvicorn` (not pre-installed in every
sandbox — see README.md).
"""
import uuid
import datetime
from typing import Optional

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib
import pandas as pd

from rule_engine import apply_rules
from soar_engine import respond
from forensics import capture_evidence, generate_report
from data_generator import FEATURE_COLUMNS

app = FastAPI(title="AI-Based Cyber Defence Platform API")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

_scaler = joblib.load("models/scaler.joblib")
_iso_forest = joblib.load("models/isolation_forest.joblib")
_rf = joblib.load("models/random_forest.joblib")

INCIDENTS = []  # in-memory incident log for the dashboard to poll
SEVERITY_THRESHOLD = 6


class TrafficEvent(BaseModel):
    duration: float
    src_bytes: float
    dst_bytes: float
    packet_count: float
    flow_rate: float
    syn_count: float
    unique_ports: float
    failed_logins: float
    source: Optional[str] = "unknown"


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/ingest")
def ingest(event: TrafficEvent):
    event_dict = event.dict()
    source = event_dict.pop("source")

    triggered_rules = apply_rules(event_dict)
    X = pd.DataFrame([{c: event_dict[c] for c in FEATURE_COLUMNS}])
    X_scaled = _scaler.transform(X)

    anomaly_flag = _iso_forest.predict(X_scaled)[0] == -1
    anomaly_score = float(-_iso_forest.score_samples(X_scaled)[0])
    ml_class = _rf.predict(X_scaled)[0]
    ml_conf = float(_rf.predict_proba(X_scaled).max())

    rule_severity = max([sev for _, sev in triggered_rules], default=0)
    ml_severity = 8 if (ml_class != "BENIGN" and ml_conf > 0.7) else (5 if anomaly_flag else 0)
    overall_severity = max(rule_severity, ml_severity)
    is_incident = overall_severity >= SEVERITY_THRESHOLD

    result = {
        "ml_classification": ml_class,
        "ml_confidence": round(ml_conf, 3),
        "anomaly_flag": bool(anomaly_flag),
        "anomaly_score": round(anomaly_score, 3),
        "triggered_rules": [r for r, _ in triggered_rules],
        "severity": overall_severity,
        "is_incident": is_incident,
    }

    if is_incident:
        incident = {
            "incident_id": str(uuid.uuid4())[:8],
            "category": ml_class if ml_class != "BENIGN" else "UNKNOWN",
            "severity": overall_severity,
            "source": source,
            "detected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "triggered_rules": result["triggered_rules"],
            "ml_anomaly_score": result["anomaly_score"],
            "ml_classification": ml_class,
        }
        actions_taken = respond(incident)
        evidence_meta = capture_evidence(incident, related_events=[event_dict])
        report_path = generate_report(incident, actions_taken, evidence_meta)

        incident["actions_taken"] = actions_taken
        incident["report_path"] = report_path
        INCIDENTS.append(incident)
        result["incident"] = incident

    return result


@app.get("/incidents")
def list_incidents():
    return {"count": len(INCIDENTS), "incidents": INCIDENTS[::-1]}
