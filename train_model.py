"""
train_model.py
---------------
Trains the two ML components of the hybrid detection engine:

1. Isolation Forest  -> unsupervised anomaly scorer (trained on BENIGN only,
                         so it works even without labeled attack data).
2. Random Forest      -> supervised multi-class classifier (attack category),
                         used when labeled data is available.

Models are persisted with joblib for use by detect.py / the FastAPI service.
"""
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
from sklearn.preprocessing import StandardScaler

from data_generator import generate_dataset, FEATURE_COLUMNS


def train():
    df = generate_dataset()
    X = df[FEATURE_COLUMNS]
    y = df["label"]

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # ---- 1. Isolation Forest (unsupervised, trained on benign traffic only) ----
    X_benign = X_scaled[y.values == "BENIGN"]
    iso_forest = IsolationForest(
        n_estimators=200, contamination=0.02, random_state=42
    )
    iso_forest.fit(X_benign)

    # ---- 2. Random Forest (supervised, multi-class) ----
    X_train, X_test, y_train, y_test = train_test_split(
        X_scaled, y, test_size=0.25, random_state=42, stratify=y
    )
    rf = RandomForestClassifier(n_estimators=300, random_state=42, class_weight="balanced")
    rf.fit(X_train, y_train)
    y_pred = rf.predict(X_test)

    print("=== Random Forest Evaluation ===")
    print(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    print(classification_report(y_test, y_pred))

    # ---- Persist models ----
    joblib.dump(scaler, "models/scaler.joblib")
    joblib.dump(iso_forest, "models/isolation_forest.joblib")
    joblib.dump(rf, "models/random_forest.joblib")
    print("Saved models to ./models/")


if __name__ == "__main__":
    train()
