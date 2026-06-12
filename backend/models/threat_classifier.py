import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
import joblib
import os

MODEL_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_PATH = os.path.join(MODEL_DIR, 'threat_classifier.pkl')

class ThreatClassifier:
    def __init__(self):
        self.model = None
        self.classes = ['Malware', 'Phishing', 'Ransomware', 'Insider Threat', 'Normal Traffic']
        self.protocols = {'TCP': 0, 'UDP': 1, 'HTTP': 2, 'DNS': 3}
        self.load_or_train()

    def generate_training_data(self):
        # Generate synthetic threat data
        # Features: [packet_size, frequency, protocol, source_reputation, payload_entropy]
        np.random.seed(42)
        n_samples = 1000
        
        # Initialize arrays
        X = np.zeros((n_samples, 5))
        y = np.zeros(n_samples)
        
        for i in range(n_samples):
            # Pick a class randomly
            cls = np.random.randint(0, 5)
            y[i] = cls
            
            if cls == 0: # Malware
                # High frequency, TCP/HTTP, poor source reputation, high entropy (packed payloads)
                packet_size = np.random.uniform(500, 1500)
                frequency = np.random.uniform(50, 200)
                protocol = np.random.choice([0, 2]) # TCP, HTTP
                reputation = np.random.uniform(0.1, 0.4)
                entropy = np.random.uniform(6.0, 7.8)
            elif cls == 1: # Phishing
                # Low frequency (single link click), HTTP, medium source reputation, normal entropy
                packet_size = np.random.uniform(200, 800)
                frequency = np.random.uniform(1, 5)
                protocol = 2 # HTTP
                reputation = np.random.uniform(0.3, 0.6)
                entropy = np.random.uniform(3.5, 5.0)
            elif cls == 2: # Ransomware
                # Massive packet size (exfiltration/encryption), high frequency, TCP, poor source reputation, high entropy
                packet_size = np.random.uniform(2000, 8000)
                frequency = np.random.uniform(100, 500)
                protocol = 0 # TCP
                reputation = np.random.uniform(0.0, 0.2)
                entropy = np.random.uniform(7.2, 8.0)
            elif cls == 3: # Insider Threat
                # Very large packet size (db dump), low-medium frequency, TCP (DB connection), high source reputation (internal IP), normal entropy
                packet_size = np.random.uniform(4000, 10000)
                frequency = np.random.uniform(2, 20)
                protocol = 0 # TCP
                reputation = np.random.uniform(0.8, 1.0)
                entropy = np.random.uniform(4.0, 6.0)
            else: # Normal Traffic
                # Normal packet size, normal frequency, mixed protocol, high source reputation, low-medium entropy
                packet_size = np.random.uniform(100, 1000)
                frequency = np.random.uniform(5, 50)
                protocol = np.random.randint(0, 4)
                reputation = np.random.uniform(0.7, 1.0)
                entropy = np.random.uniform(2.5, 5.0)
                
            X[i] = [packet_size, frequency, protocol, reputation, entropy]
            
        return X, y

    def train(self):
        print("Training Threat Classifier model...")
        X, y = self.generate_training_data()
        self.model = RandomForestClassifier(n_estimators=100, random_state=42)
        self.model.fit(X, y)
        # Ensure directory exists
        os.makedirs(MODEL_DIR, exist_ok=True)
        joblib.dump(self.model, MODEL_PATH)
        print("Threat Classifier model saved successfully.")

    def load_or_train(self):
        if os.path.exists(MODEL_PATH):
            try:
                self.model = joblib.load(MODEL_PATH)
            except Exception as e:
                print(f"Failed to load model: {e}. Retraining...")
                self.train()
        else:
            self.train()

    def predict(self, packet_size, frequency, protocol_name, source_reputation, payload_entropy):
        if not self.model:
            raise Exception("Model not trained or loaded.")
        
        protocol_idx = self.protocols.get(protocol_name.upper(), 0)
        features = np.array([[packet_size, frequency, protocol_idx, source_reputation, payload_entropy]])
        
        prediction = self.model.predict(features)[0]
        probabilities = self.model.predict_proba(features)[0]
        
        confidence = probabilities[int(prediction)] * 100
        category = self.classes[int(prediction)]
        
        # Generate model explanation based on features
        explanations = []
        if payload_entropy > 6.5:
            explanations.append("High payload entropy indicates potential packing or encryption.")
        if source_reputation < 0.3:
            explanations.append("Extremely poor source IP reputation score.")
        if frequency > 150:
            explanations.append("Abnormally high connection frequency observed.")
        if packet_size > 5000:
            explanations.append("Large data payloads indicate potential bulk exfiltration.")
            
        explanation_str = " ".join(explanations) if explanations else "Features align with standard patterns of this category."
        
        return {
            'predicted_class': category,
            'confidence': float(round(confidence, 2)),
            'explanation': explanation_str,
            'probabilities': {self.classes[i]: float(round(p * 100, 2)) for i, p in enumerate(probabilities)}
        }
