# AI-Based Cyber Defence Platform — Code Scaffold

A working prototype implementing the full detect -> respond -> investigate
pipeline described in the accompanying project report.

## What's included

| File | Purpose |
|---|---|
| `data_generator.py` | Generates synthetic network-flow traffic (BENIGN, PORT_SCAN, BRUTE_FORCE, DOS). Swap for real CICIDS2017/NSL-KDD CSV for your final submission — keep the same `FEATURE_COLUMNS`. |
| `train_model.py` | Trains Isolation Forest (unsupervised) + Random Forest (supervised) and saves them to `models/`. |
| `rule_engine.py` | Fast signature/threshold-based detection rules. |
| `soar_engine.py` | Incident-response playbooks (simulated actions), logs to `evidence/action_log.jsonl`. |
| `forensics.py` | Captures evidence, computes SHA-256 for chain of custody, generates Markdown incident reports. |
| `main_pipeline.py` | **Run this first** — end-to-end CLI demo: streams events -> detects -> responds -> generates forensic reports. |
| `api.py` | FastAPI service exposing `/ingest` and `/incidents` endpoints for a real dashboard/front-end. |

## Quick start

```bash
pip install -r requirements.txt

# 1. Train the detection models (creates models/*.joblib)
python3 train_model.py

# 2. Run the full end-to-end demo (creates evidence/ with reports + action logs)
python3 main_pipeline.py

# 3. (Optional) Run the live API so a dashboard can POST real-time events
uvicorn api:app --reload --port 8000
# then: curl -X POST http://localhost:8000/ingest -H "Content-Type: application/json" \
#   -d '{"duration":0.2,"src_bytes":60,"dst_bytes":10,"packet_count":3,"flow_rate":300,"syn_count":2,"unique_ports":80,"failed_logins":0}'
```

## Using a real dataset instead of synthetic data

1. Download **CICIDS2017** (https://www.unb.ca/cic/datasets/ids-2017.html) or **NSL-KDD**.
2. Map the dataset's columns to the 8 features in `FEATURE_COLUMNS` (`data_generator.py`), or extend that list and retrain.
3. Replace `generate_dataset()` with a `pd.read_csv(...)` loader that returns the same schema (feature columns + `label`).
4. Re-run `train_model.py` — everything downstream (rules, SOAR, forensics, API) works unchanged.

## Extending this for a stronger final-year submission

- Swap Random Forest for **XGBoost** or an **LSTM** (sequence-based) model and compare results in your report's evaluation chapter.
- Replace the synthetic data producer with a **Kafka** topic and a real packet-capture-to-flow-feature converter (e.g., using `scapy` or `CICFlowMeter`).
- Wire `soar_engine.execute_action()` to a real (lab-only!) firewall API (e.g., `iptables` on a VM) instead of simulated logging.
- Build a small React dashboard that polls `GET /incidents` and renders a live incident feed + timeline — pairs well with the architecture chapter of the report.
- Add unit tests (`pytest`) for `rule_engine.py` and `forensics.py` to strengthen your Testing chapter.

## Folder structure after running

```
code/
├── data/synthetic_traffic.csv
├── models/{scaler,isolation_forest,random_forest}.joblib
├── evidence/
│   ├── action_log.jsonl
│   ├── evidence_<id>.json
│   └── report_<id>.md
├── data_generator.py
├── rule_engine.py
├── train_model.py
├── main_pipeline.py
├── soar_engine.py
├── forensics.py
├── api.py
└── requirements.txt
```
