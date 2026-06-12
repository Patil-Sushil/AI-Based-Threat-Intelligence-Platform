import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
import joblib
import os

MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(MODEL_DIR, 'anomaly_detector.pkl')

class AnomalyDetector:
    def __init__(self):
        self.model = None
        self.load_or_train()

    def generate_training_data(self):
        # Generate mostly normal traffic data with a few anomalies
        np.random.seed(42)
        n_samples = 800
        
        # Features: [traffic_volume (MB/s), error_rate (0-1), unique_ports, session_duration (s)]
        # Normal traffic baseline:
        volume = np.random.normal(loc=15, scale=5, size=(n_samples, 1)) # ~15 MB/s
        error_rate = np.random.beta(a=1, b=20, size=(n_samples, 1)) # very low error rate (~5%)
        unique_ports = np.random.randint(low=1, high=5, size=(n_samples, 1)) # touches few ports
        duration = np.random.exponential(scale=60, size=(n_samples, 1)) # typical short-medium connections
        
        X_normal = np.hstack([volume, error_rate, unique_ports, duration])
        # Ensure values stay logical
        X_normal = np.clip(X_normal, 0, None)
        
        return X_normal

    def train(self):
        print("Training Anomaly Detector model...")
        X = self.generate_training_data()
        # contamination=0.03 means we expect ~3% outliers in the training set
        self.model = IsolationForest(n_estimators=100, contamination=0.03, random_state=42)
        self.model.fit(X)
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        print("Anomaly Detector model saved successfully.")

    def load_or_train(self):
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception as e:
                print(f"Failed to load anomaly model: {e}. Retraining...")
                self.train()
        else:
            self.train()

    def detect(self, volume, error_rate, unique_ports, duration):
        if not self.model:
            raise Exception("Model not trained or loaded.")
            
        features = np.array([[volume, error_rate, unique_ports, duration]])
        
        # Isolation Forest prediction: 1 = normal, -1 = anomaly
        pred = self.model.predict(features)[0]
        score = self.model.score_samples(features)[0]
        
        # Convert Isolation Forest score to an anomaly probability or readable score (0% to 100%)
        # Score is typically negative; values closer to 0 or positive are normal, more negative values (e.g. < -0.6) are anomalies
        anomaly_percentage = float(np.clip((0.6 - score) / 0.4 * 100, 0, 100))
        
        is_anomaly = bool(pred == -1)
        
        # Construct dynamic reasons
        reasons = []
        if volume > 40:
            reasons.append(f"Traffic volume ({volume} MB/s) is significantly above normal baselines.")
        if error_rate > 0.3:
            reasons.append(f"Abnormally high connection error rate ({round(error_rate * 100)}%).")
        if unique_ports > 10:
            reasons.append(f"Device touched {unique_ports} unique ports in a short span (potential port scan).")
        if duration > 600:
            reasons.append(f"Session duration ({round(duration)}s) is extremely long.")
            
        reasons_str = " ".join(reasons) if reasons else "Traffic variables deviate slightly from standard profiles."
        
        return {
            'is_anomaly': is_anomaly,
            'anomaly_score': float(round(anomaly_percentage, 2)),
            'reasons': reasons_str,
            'raw_score': float(round(score, 4))
        }
