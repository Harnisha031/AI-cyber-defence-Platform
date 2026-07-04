"""
soar_engine.py
--------------
A minimal Security Orchestration, Automation & Response (SOAR) engine.
Maps incident categories to playbooks and executes (simulated) containment
actions. In a real deployment, `execute_action()` would call real firewall /
EDR / IAM APIs; here it safely logs the action so the pipeline is demonstrable
without touching live infrastructure.
"""
import json
import datetime
import os

ACTION_LOG_PATH = "evidence/action_log.jsonl"

PLAYBOOKS = {
    "PORT_SCAN":    [("block_ip", "Block source IP at perimeter firewall")],
    "BRUTE_FORCE":  [("block_ip", "Block source IP"), ("lock_account", "Force account lockout / password reset")],
    "DOS":          [("block_ip", "Rate-limit / block source IP"), ("scale_resources", "Trigger auto-scaling / traffic scrubbing")],
    "DEFAULT":      [("notify_analyst", "Escalate to human analyst for manual triage")],
}


def execute_action(action_name: str, description: str, incident: dict):
    """Simulated action execution — logs to an append-only action log."""
    os.makedirs(os.path.dirname(ACTION_LOG_PATH), exist_ok=True)
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "action": action_name,
        "description": description,
        "incident_id": incident.get("incident_id"),
        "category": incident.get("category"),
        "source": incident.get("source", "unknown"),
        "status": "SIMULATED_SUCCESS",
    }
    with open(ACTION_LOG_PATH, "a") as f:
        f.write(json.dumps(record) + "\n")
    return record


def respond(incident: dict) -> list:
    """Runs the appropriate playbook for an incident and returns actions taken."""
    category = incident.get("category", "DEFAULT")
    playbook = PLAYBOOKS.get(category, PLAYBOOKS["DEFAULT"])
    actions_taken = [execute_action(name, desc, incident) for name, desc in playbook]
    return actions_taken
