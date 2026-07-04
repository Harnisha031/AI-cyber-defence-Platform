"""
main_pipeline.py
----------------
End-to-end demo: streams synthetic events -> hybrid detection (rules + ML)
-> alert correlation -> incident -> SOAR response -> forensic evidence capture
-> report generation.

Run: python3 main_pipeline.py
"""
import uuid
import datetime
import joblib
import numpy as np

from data_generator import generate_dataset, stream_events, FEATURE_COLUMNS
from rule_engine import apply_rules
from soar_engine import respond
from forensics import capture_evidence, generate_report

SEVERITY_THRESHOLD_FOR_RESPONSE = 6
CORRELATION_WINDOW = 5  # group up to N recent triggering events per source into one incident


def load_models():
    scaler = joblib.load("models/scaler.joblib")
    iso_forest = joblib.load("models/isolation_forest.joblib")
    rf = joblib.load("models/random_forest.joblib")
    return scaler, iso_forest, rf


def score_event(event, scaler, iso_forest, rf):
    import pandas as pd
    X = pd.DataFrame([{c: event[c] for c in FEATURE_COLUMNS}])
    X_scaled = scaler.transform(X)

    anomaly_flag = iso_forest.predict(X_scaled)[0] == -1  # -1 = anomaly
    anomaly_score = float(-iso_forest.score_samples(X_scaled)[0])  # higher = more anomalous

    ml_class = rf.predict(X_scaled)[0]
    ml_confidence = float(np.max(rf.predict_proba(X_scaled)))

    return anomaly_flag, round(anomaly_score, 3), ml_class, round(ml_confidence, 3)


def run_pipeline(max_events=200):
    scaler, iso_forest, rf = load_models()
    df = generate_dataset(n_benign=150, n_attack_each=20)  # smaller live-demo batch

    incident_count = 0
    processed = 0

    print(f"{'EVENT':<6} {'TRUE_LABEL':<12} {'ML_PRED':<12} {'ANOMALY':<8} {'RULES':<30} INCIDENT?")
    print("-" * 95)

    for event in stream_events(df):
        processed += 1
        if processed > max_events:
            break

        true_label = event.pop("label")
        triggered_rules = apply_rules(event)
        anomaly_flag, anomaly_score, ml_class, ml_conf = score_event(event, scaler, iso_forest, rf)

        rule_severity = max([sev for _, sev in triggered_rules], default=0)
        ml_severity = 8 if (ml_class != "BENIGN" and ml_conf > 0.7) else (5 if anomaly_flag else 0)
        overall_severity = max(rule_severity, ml_severity)

        is_incident = overall_severity >= SEVERITY_THRESHOLD_FOR_RESPONSE
        rule_names = [r for r, _ in triggered_rules]

        print(f"{processed:<6} {true_label:<12} {ml_class:<12} {str(anomaly_flag):<8} {str(rule_names):<30} {'YES' if is_incident else 'no'}")

        if is_incident:
            incident_count += 1
            incident = {
                "incident_id": str(uuid.uuid4())[:8],
                "category": ml_class if ml_class != "BENIGN" else (rule_names[0].split("_SIGNATURE")[0] if rule_names else "UNKNOWN"),
                "severity": overall_severity,
                "source": f"synthetic-host-{processed}",
                "detected_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "triggered_rules": rule_names,
                "ml_anomaly_score": anomaly_score,
                "ml_classification": ml_class,
            }

            actions_taken = respond(incident)
            evidence_meta = capture_evidence(incident, related_events=[event])
            report_path = generate_report(incident, actions_taken, evidence_meta)

            print(f"        -> Incident {incident['incident_id']} ({incident['category']}, sev={overall_severity}) "
                  f"| {len(actions_taken)} action(s) taken | report: {report_path}")

    print("-" * 95)
    print(f"Processed {processed} events -> {incident_count} incidents generated.")
    print("See ./evidence/ for evidence bundles, action logs, and Markdown reports.")


if __name__ == "__main__":
    run_pipeline()
