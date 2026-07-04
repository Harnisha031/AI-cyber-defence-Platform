"""
rule_engine.py
--------------
Lightweight signature/threshold-based detection — the fast, low-false-positive
first line of defense that runs alongside the ML models.
"""

def apply_rules(event: dict) -> list:
    """Returns a list of (rule_name, severity) tuples for any rule the event triggers."""
    triggered = []

    if event.get("unique_ports", 0) > 30:
        triggered.append(("PORT_SCAN_SIGNATURE", 6))

    if event.get("failed_logins", 0) > 10:
        triggered.append(("BRUTE_FORCE_SIGNATURE", 7))

    if event.get("syn_count", 0) > 150:
        triggered.append(("SYN_FLOOD_SIGNATURE", 9))

    if event.get("flow_rate", 0) > 2000:
        triggered.append(("HIGH_FLOW_RATE_DOS_SIGNATURE", 8))

    return triggered
