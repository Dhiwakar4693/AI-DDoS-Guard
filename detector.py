import os
import threading
import numpy as np
import joblib

from sklearn.ensemble import IsolationForest


class AnomalyDetector:

    def __init__(self):

        self.model = None
        self.n = 0
        self.lock = threading.RLock()

        default_model_path = (
            "/tmp/ddos_model.joblib"
            if os.getenv("VERCEL")
            else "ddos_model.joblib"
        )
        self.model_path = os.getenv(
            "MODEL_PATH",
            default_model_path
        )

        self.load_model()

    # ---------------------------------
    # LOAD SAVED MODEL
    # ---------------------------------

    def load_model(self):

        if os.path.exists(self.model_path):

            try:

                saved = joblib.load(self.model_path)

                with self.lock:
                    self.model = saved["model"]
                    self.n = saved["trained_on"]

                print("Saved ML model loaded successfully.")

            except Exception as e:

                print("Model loading failed:", e)

    # ---------------------------------
    # SAVE MODEL
    # ---------------------------------

    def save_model(self, model, count):

        directory = os.path.dirname(
            os.path.abspath(self.model_path)
        )

        os.makedirs(directory, exist_ok=True)

        joblib.dump(
            {
                "model": model,
                "trained_on": count
            },
            self.model_path
        )

    # ---------------------------------
    # FEATURE EXTRACTION
    # ---------------------------------

    def extract_features(self, f):

        return np.array([[
            float(f["requests_per_minute"]),
            float(f["path_length"]),
            float(f["requests_per_second_est"])
        ]])

    # ---------------------------------
    # TRAFFIC ANALYSIS
    # ---------------------------------

    def analyze(self, f):

        x = self.extract_features(f)

        rpm = float(f["requests_per_minute"])

        reasons = []

        rule_anomaly = False
        ml_anomaly = False
        score = None

        # Rule-based detection

        if rpm >= 90:

            reasons.append(
                "Very high source request rate"
            )

            rule_anomaly = True

        elif rpm >= 45:

            reasons.append(
                "Elevated source request rate"
            )

            rule_anomaly = True

        # Machine learning detection

        with self.lock:

            model = self.model

            if model is not None:

                score = float(
                    model.decision_function(x)[0]
                )

                prediction = int(
                    model.predict(x)[0]
                )

                if prediction == -1:

                    reasons.append(
                        "Isolation Forest flagged unusual traffic"
                    )

                    ml_anomaly = True

        anomaly = rule_anomaly or ml_anomaly

        # Severity calculation

        if rpm >= 90:

            severity = "high"

        elif anomaly:

            severity = "medium"

        else:

            severity = "low"

        return {

            "anomaly": bool(anomaly),

            "severity": severity,

            "ml_status": (
                "trained"
                if model is not None
                else "collecting_baseline"
            ),

            "ml_score": (
                round(score, 5)
                if score is not None
                else None
            ),

            "rule_anomaly": rule_anomaly,

            "ml_anomaly": ml_anomaly,

            "reasons": (
                reasons
                if reasons
                else ["No configured rule triggered"]
            )
        }

    # ---------------------------------
    # MODEL TRAINING
    # ---------------------------------

    def train(self, rows):

        if len(rows) < 100:

            return {
                "ok": False,
                "message": (
                    f"Need 100 observations; "
                    f"found {len(rows)}."
                )
            }

        x = np.array([[
            float(r["requests_per_minute"]),
            float(r["path_length"]),
            float(r["requests_per_second_est"])
        ] for r in rows])

        if not np.isfinite(x).all():

            return {
                "ok": False,
                "message": "Training data contains invalid values."
            }

        model = IsolationForest(
            n_estimators=150,
            contamination=0.03,
            random_state=42,
            n_jobs=-1
        )

        model.fit(x)

        try:

            self.save_model(model, len(rows))

        except Exception as e:

            return {
                "ok": False,
                "message": "Could not save model: " + str(e)
            }

        with self.lock:

            self.model = model
            self.n = len(rows)

        return {

            "ok": True,

            "trained_on": len(rows),

            "message": (
                "Isolation Forest trained and saved successfully."
            )
        }

    # ---------------------------------
    # MODEL STATUS
    # ---------------------------------

    def status(self):

        with self.lock:

            return {

                "state": (
                    "trained"
                    if self.model is not None
                    else "collecting_baseline"
                ),

                "trained_on": self.n,

                "minimum_training_samples": 100

            }
