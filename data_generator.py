"""
data_generator.py
------------------
Generates synthetic network-flow-style traffic data that mimics the structure
of public IDS datasets (CICIDS2017 / NSL-KDD): numeric flow features + a label.

Why synthetic data? This lets the whole pipeline run offline, instantly,
with no download required. For your actual final year submission, swap this
module out for the real CICIDS2017/NSL-KDD CSV (same downstream code works
unchanged as long as you keep FEATURE_COLUMNS consistent) — see README.md.
"""
import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "duration", "src_bytes", "dst_bytes", "packet_count",
    "flow_rate", "syn_count", "unique_ports", "failed_logins"
]

RNG = np.random.default_rng(42)


def _benign_batch(n):
    return pd.DataFrame({
        "duration": RNG.normal(2.0, 0.5, n).clip(0.1),
        "src_bytes": RNG.normal(500, 100, n).clip(10),
        "dst_bytes": RNG.normal(800, 150, n).clip(10),
        "packet_count": RNG.normal(15, 4, n).clip(1),
        "flow_rate": RNG.normal(50, 10, n).clip(1),
        "syn_count": RNG.integers(0, 2, n),
        "unique_ports": RNG.integers(1, 3, n),
        "failed_logins": np.zeros(n),
        "label": "BENIGN",
    })


def _port_scan_batch(n):
    return pd.DataFrame({
        "duration": RNG.normal(0.2, 0.05, n).clip(0.01),
        "src_bytes": RNG.normal(60, 10, n).clip(1),
        "dst_bytes": RNG.normal(10, 5, n).clip(1),
        "packet_count": RNG.normal(3, 1, n).clip(1),
        "flow_rate": RNG.normal(300, 50, n).clip(1),
        "syn_count": RNG.integers(1, 3, n),
        "unique_ports": RNG.integers(40, 200, n),
        "failed_logins": np.zeros(n),
        "label": "PORT_SCAN",
    })


def _brute_force_batch(n):
    return pd.DataFrame({
        "duration": RNG.normal(1.0, 0.3, n).clip(0.1),
        "src_bytes": RNG.normal(200, 40, n).clip(1),
        "dst_bytes": RNG.normal(150, 30, n).clip(1),
        "packet_count": RNG.normal(8, 2, n).clip(1),
        "flow_rate": RNG.normal(120, 20, n).clip(1),
        "syn_count": RNG.integers(0, 2, n),
        "unique_ports": RNG.integers(1, 2, n),
        "failed_logins": RNG.integers(15, 60, n),
        "label": "BRUTE_FORCE",
    })


def _dos_batch(n):
    return pd.DataFrame({
        "duration": RNG.normal(0.05, 0.01, n).clip(0.001),
        "src_bytes": RNG.normal(1500, 300, n).clip(10),
        "dst_bytes": RNG.normal(5, 2, n).clip(0.1),
        "packet_count": RNG.normal(500, 100, n).clip(10),
        "flow_rate": RNG.normal(5000, 800, n).clip(10),
        "syn_count": RNG.integers(200, 500, n),
        "unique_ports": RNG.integers(1, 2, n),
        "failed_logins": np.zeros(n),
        "label": "DOS",
    })


def generate_dataset(n_benign=4000, n_attack_each=400, shuffle=True):
    """Returns a labeled DataFrame combining benign and attack traffic."""
    parts = [
        _benign_batch(n_benign),
        _port_scan_batch(n_attack_each),
        _brute_force_batch(n_attack_each),
        _dos_batch(n_attack_each),
    ]
    df = pd.concat(parts, ignore_index=True)
    if shuffle:
        df = df.sample(frac=1.0, random_state=42).reset_index(drop=True)
    return df


def stream_events(df, batch_size=1):
    """Generator that yields rows one at a time to simulate a live event stream."""
    for _, row in df.iterrows():
        yield row.to_dict()


if __name__ == "__main__":
    dataset = generate_dataset()
    dataset.to_csv("data/synthetic_traffic.csv", index=False)
    print(f"Generated {len(dataset)} rows -> data/synthetic_traffic.csv")
    print(dataset["label"].value_counts())
