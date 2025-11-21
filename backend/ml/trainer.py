import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, classification_report, confusion_matrix
import pickle
import os
import json
import warnings
from datetime import datetime
import glob
import random
import logging
from datetime import datetime
import json

# Suppress sklearn warnings for cleaner output
warnings.filterwarnings('ignore', category=UserWarning)


class TrainingLogger:
    def __init__(self, log_file='data/logs/model_training.log'):
        self.log_file = log_file
        # Ensure logs directory exists
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Setup structured logging
        self.logger = logging.getLogger('TrainingLogger')
        self.logger.setLevel(logging.INFO)
        
        # Remove existing handlers to avoid duplicates
        self.logger.handlers.clear()
        
        # Create file handler
        handler = logging.FileHandler(log_file)
        formatter = logging.Formatter('%(asctime)s | %(levelname)s | %(message)s')
        handler.setFormatter(formatter)
        self.logger.addHandler(handler)
    
    def log_training_start(self, dataset_samples):
        """Log training session start"""
        message = f"TRAINING_START | Session: {datetime.now().strftime('%Y%m%d_%H%M%S')}"
        self.logger.info(message)
        print(f"📝 {message}")
    
    def log_model_performance(self, model_name, metrics, training_samples):
        """Log detailed model performance"""
        log_entry = {
            "event": "MODEL_TRAINING",
            "model": model_name,
            "timestamp": datetime.now().isoformat(),
            "training_samples": training_samples,
            "performance": {
                "accuracy": f"{metrics['accuracy']:.4f}",
                "precision": f"{metrics['precision']:.4f}",
                "recall": f"{metrics['recall']:.4f}",
                "f1_score": f"{metrics['f1']:.4f}"
            },
            "status": "SUCCESS"
        }
        
        message = f"MODEL_PERFORMANCE | {model_name} | Accuracy: {metrics['accuracy']:.4f} | Precision: {metrics['precision']:.4f} | Recall: {metrics['recall']:.4f} | F1-Score: {metrics['f1']:.4f} | Dataset: {training_samples}"
        self.logger.info(message)
        print(f"📊 {message}")
        
        return log_entry
    
    def log_feature_importance(self, feature_data):
        """Log feature importance analysis"""
        top_features = feature_data.head(3)
        features_str = ", ".join([f"{row['feature']}({row['importance']:.3f})" for _, row in top_features.iterrows()])
        
        message = f"FEATURE_ANALYSIS | Top Features: {features_str}"
        self.logger.info(message)
        print(f"🎯 {message}")
    
    def log_training_complete(self, dt_f1, rf_f1, total_time=None):
        """Log training session completion"""
        winner = "Random Forest" if rf_f1 > dt_f1 else "Decision Tree"
        
        message = f"TRAINING_COMPLETE | Best Model: {winner} | DT F1: {dt_f1:.4f} | RF F1: {rf_f1:.4f}"
        if total_time:
            message += f" | Duration: {total_time:.1f}s"
        
        self.logger.info(message)
        print(f"✅ {message}")
    
    def log_error(self, error_msg, context=""):
        """Log training errors"""
        message = f"TRAINING_ERROR | {context} | Error: {str(error_msg)}"
        self.logger.error(message)
        print(f"❌ {message}")
    
    def log_dataset_info(self, total_samples, normal_count, attack_count):
        """Log dataset composition"""
        message = f"Training models..."
        self.logger.info(message)
        print(f"📊 {message}")


class RogueAPTrainer:
    def __init__(self, data_path='data/datasets/'):
        self.data_path = data_path
        self.models = {}
        self.encoders = {}
        self.scaler = StandardScaler()
        
        # Features to be used
        self.feature_columns = ['rssi', 'rtt', 'frequency', 'channel', 'encryption_encoded', 'vendor_encoded']
        
        # Ensure directories exist
        os.makedirs('data/models', exist_ok=True)
        os.makedirs('data/processed', exist_ok=True)

        self.training_logger = TrainingLogger()
    
    def capture_dataset(self, n_samples=100000):
        """Capture datasets with proper attack/normal patterns"""
        print("Getting dataset...")
        print(f"Target Data: {n_samples}")
        
        # Split evenly between normal and attack
        n_normal = n_samples // 2
        n_attack = n_samples - n_normal
        
        print(f"Normal Data: {n_normal}")
        print(f"Attack Data: {n_attack}")
        
        normal_data = self.normal_networks(n_normal)
        attack_data = self.attack_networks(n_attack)
        
        # Combine datasets
        combined_data = pd.concat([normal_data, attack_data], ignore_index=True)
        
        # Shuffle the dataset
        combined_data = combined_data.sample(frac=1, random_state=42).reset_index(drop=True)
        
        print(f"\nDataset created:")
        print(f"Total Data: {len(combined_data)}")
        print(f"Label distribution:")
        print(combined_data['label'].value_counts())
        
        return combined_data
    
    def normal_networks(self, n_samples):
        """Generate realistic normal network patterns with more variance"""
        networks = []
        
        # Normal network patterns
        normal_ssid_patterns = [
            "CorpNetwork", "Office_WiFi", "CompanyNet", "SecureAccess", "Enterprise",
            "IT_Department", "MainOffice", "Conference_Room", "Guest_Access", "Facilities",
            "HomeNetwork", "Linksys", "NETGEAR", "ASUS_Router", "TP_Link", "MyWiFi",
            "WiFi_Network", "Home", "Router", "Wireless", "HUAWEI", "PLDTWIFI", "GLOBE",
            "SMART", "CONVERGE"
        ]
        
        encryption_types = ["WPA3", "WPA2", "WPA", "Open"]  # Some normal networks are open too
        vendors = ["Cisco", "Netgear", "Aruba", "Ubiquiti", "ASUS", "TP-Link", "Linksys", "Unknown", "D-Link"]
        
        for i in range(n_samples):
            # Normal characteristics with wider variance
            rssi = np.random.normal(-55, 25)  # More variance in signal strength
            rssi = max(-100, min(-10, rssi))  # Allow some strong signals in normal
            
            # RTT with more realistic variance - some normal networks can have high RTT too
            if np.random.random() < 0.1:  # 10% of normal networks have high RTT (congested/distant)
                rtt = np.random.uniform(80, 200)
            else:
                base_rtt = 15 + (abs(rssi) - 40) * 0.2  # Looser correlation
                rtt = max(3, np.random.normal(base_rtt, 15))  # More variance
            
            frequency = np.random.choice([2.4, 5.0], p=[0.65, 0.35])
            
            if frequency == 2.4:
                channel = np.random.choice([1, 6, 11], p=[0.3, 0.4, 0.3])
            else:
                channel = np.random.choice([36, 40, 44, 48, 149, 153, 157, 161])
            
            ssid = f"{np.random.choice(normal_ssid_patterns)}_{np.random.randint(1, 999):03d}"
            
            # Some normal networks use Open or WEP (older/guest networks)
            encryption = np.random.choice(encryption_types, p=[0.25, 0.55, 0.15, 0.05])
            
            # Mix of vendors including some Unknown
            vendor = np.random.choice(vendors, p=[0.15, 0.15, 0.1, 0.1, 0.1, 0.1, 0.1, 0.15, 0.05])
            
            networks.append({
                'ssid': ssid,
                'rssi': rssi,
                'rtt': rtt,
                'encryption': encryption,
                'frequency': frequency,
                'channel': channel,
                'vendor': vendor,
                'label': 0  # Normal network
            })
        
        return pd.DataFrame(networks)
    
    def attack_networks(self, n_samples):
        """Generate attack network patterns with more realistic overlapping characteristics"""
        networks = []
        
        # More subtle attack patterns that overlap with normal networks
        suspicious_ssid_patterns = [
            # Mix of obviously suspicious and subtle ones
            "Free_WiFi", "FREE_INTERNET", "Public_WiFi", "Guest_Network", "Open_Access",
            "WiFi_Guest", "Internet_Free", "Hotspot", "FreeNet", "OpenWiFi",
            # Some that could be legitimate but are commonly used by attackers
            "WiFi", "Network", "Internet", "Access_Point", "Wireless",
            "Guest", "Public", "Free", "Open", "Default",
            # Occasional obviously malicious ones (but fewer)
            "Evil_Twin", "Honeypot", "Test_Network", "Temp_WiFi"
        ]
        
        for i in range(n_samples):
            # Make attack patterns more subtle and overlapping with normal
            
            # Only 30% of attacks have very strong signals (evil twins)
            if np.random.random() < 0.3:  
                rssi = np.random.uniform(-35, -15)  # Strong signal attacks
                rtt = np.random.uniform(20, 100)    # Moderate RTT to be less obvious
            else:
                rssi = np.random.normal(-50, 30)    # Mix with normal range
                rssi = max(-95, min(-15, rssi))
                
                # Only some attacks have very high RTT
                if np.random.random() < 0.4:  # 40% have high RTT
                    rtt = np.random.uniform(100, 300)
                else:
                    rtt = np.random.uniform(10, 80)  # Overlaps with normal
            
            # Encryption - attacks can use any encryption
            if np.random.random() < 0.4:  # 40% open/weak
                encryption = np.random.choice(["Open", "WEP"], p=[0.7, 0.3])
            else:  # 60% use normal encryption to blend in
                encryption = np.random.choice(["WPA2", "WPA3", "WPA"], p=[0.6, 0.25, 0.15])
            
            # More realistic frequency distribution
            frequency = np.random.choice([2.4, 5.0], p=[0.75, 0.25])
            
            if frequency == 2.4:
                channel = np.random.choice([1, 6, 11], p=[0.35, 0.45, 0.2])
            else:
                channel = np.random.choice([36, 40, 44, 48, 149, 153, 157, 161])
            
            # SSID patterns - mix of suspicious and normal-looking
            if np.random.random() < 0.7:  # 70% use suspicious patterns
                ssid = f"{np.random.choice(suspicious_ssid_patterns)}_{np.random.randint(1, 999):03d}"
            else:  # 30% mimic normal networks
                normal_patterns = ["CorpNet", "Office", "Home", "Network", "WiFi", "Router"]
                ssid = f"{np.random.choice(normal_patterns)}_{np.random.randint(1, 999):03d}"
            
            # Vendor distribution - not all attacks are "Unknown"
            vendors = ["Unknown", "Cisco", "Netgear", "ASUS", "TP-Link", "D-Link", "Linksys"]
            vendor_probs = [0.45, 0.1, 0.1, 0.1, 0.1, 0.1, 0.05]  # Some known vendors too
            vendor = np.random.choice(vendors, p=vendor_probs)
            
            networks.append({
                'ssid': ssid,
                'rssi': rssi,
                'rtt': rtt,
                'encryption': encryption,
                'frequency': frequency,
                'channel': channel,
                'vendor': vendor,
                'label': 1,  # Attack network
                'attack_type': "mixed_attack_patterns"
            })
        
        return pd.DataFrame(networks)
    
    def preprocess_data(self, df):
        """Preprocess the dataset for training"""
        print("Preprocessing data...")
        
        # Encode categorical variables
        categorical_features = ['encryption', 'vendor']
        
        for feature in categorical_features:
            self.encoders[feature] = LabelEncoder()
            df[f'{feature}_encoded'] = self.encoders[feature].fit_transform(df[feature].astype(str))
        
        # Prepare features (matching your application's expected format)
        feature_cols = ['rssi', 'rtt', 'frequency', 'channel', 'encryption_encoded', 'vendor_encoded']
        
        X = df[feature_cols]
        y = df['label']
        
        # Scale features
        X_scaled = self.scaler.fit_transform(X)
        X_scaled = pd.DataFrame(X_scaled, columns=feature_cols)
        
        # Save processed data
        processed_df = df.copy()
        processed_df[feature_cols] = X_scaled
        processed_df.to_csv('data/processed/cleaned_data.csv', index=False)
        
        
        return X_scaled, y, df
    
    def train_models(self):
        """Train Decision Tree and Random Forest models"""
        training_start_time = datetime.now()
        
        print("=" * 60)
        print("TRAINING ROGUE AP DETECTION MODELS")
        print("=" * 60)
        
        try:
            # Create synthetic balanced dataset
            df = self.capture_dataset(n_samples=100000)
            
            # LOG: Training start
            self.training_logger.log_training_start(len(df))
            
            # LOG: Dataset composition
            normal_count = len(df[df['label'] == 0])
            attack_count = len(df[df['label'] == 1])
            self.training_logger.log_dataset_info(len(df), normal_count, attack_count)
            
            # Preprocess data
            X, y, original_df = self.preprocess_data(df)
            
            # Verify we have both classes
            unique_labels = y.unique()
            print(f"Labels in dataset: {unique_labels}")
            
            if len(unique_labels) < 2:
                error_msg = f"Need both classes for training! Found: {unique_labels}"
                self.training_logger.log_error(error_msg, "Data Validation")
                raise ValueError(error_msg)
            
            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )
            
            # Train Decision Tree
            print(f"\nTraining Decision Tree...")
            dt_model = DecisionTreeClassifier(
                random_state=42,
                max_depth=10,
                min_samples_split=20,
                min_samples_leaf=10,
                max_features='sqrt'
            )
            dt_model.fit(X_train, y_train)
            
            # Train Random Forest
            print(f"Training Random Forest...")
            rf_model = RandomForestClassifier(
                n_estimators=100,
                random_state=42,
                max_depth=10,
                min_samples_split=20,
                min_samples_leaf=10,
                max_features='sqrt',
                n_jobs=-1
            )
            rf_model.fit(X_train, y_train)
            
            # Store models
            self.models['decision_tree'] = dt_model
            self.models['random_forest'] = rf_model
            
            # Evaluate models with logging
            print(f"\nEVALUATING MODELS")
            print("=" * 40)
            
            dt_metrics = self.evaluate_model(dt_model, X_test, y_test, "Decision Tree")
            rf_metrics = self.evaluate_model(rf_model, X_test, y_test, "Random Forest")
            
            # LOG: Model performance
            dt_log_entry = self.training_logger.log_model_performance("Decision Tree", dt_metrics, len(X_train))
            rf_log_entry = self.training_logger.log_model_performance("Random Forest", rf_metrics, len(X_train))
            
            # Feature importance
            feature_importance = self.analyze_feature_importance(rf_model)
            
            # LOG: Feature importance
            self.training_logger.log_feature_importance(feature_importance)
            
            # Save everything
            self.save_models()
            self.save_evaluation_metrics(dt_metrics, rf_metrics, len(X_train), original_df)
            
            # Calculate training duration
            training_duration = (datetime.now() - training_start_time).total_seconds()
            
            # LOG: Training completion
            self.training_logger.log_training_complete(dt_metrics['f1'], rf_metrics['f1'], training_duration)
            
            print("\n" + "=" * 60)
            print("MODEL TRAINING COMPLETED SUCCESSFULLY!")
            print("=" * 60)
            print(f"Decision Tree F1-Score: {dt_metrics['f1']:.4f}")
            print(f"Random Forest F1-Score: {rf_metrics['f1']:.4f}")
            print(f"Training Duration: {training_duration:.1f} seconds")
            
            return dt_metrics, rf_metrics
            
        except Exception as e:
            # LOG: Training error
            self.training_logger.log_error(str(e), "Training Process")
            print(f"Training failed: {e}")
            raise
    
    def evaluate_model(self, model, X_test, y_test, model_name):
        """Evaluate model performance"""
        y_pred = model.predict(X_test)
        
        metrics = {
            'accuracy': accuracy_score(y_test, y_pred),
            'precision': precision_score(y_test, y_pred, zero_division=0),
            'recall': recall_score(y_test, y_pred, zero_division=0),
            'f1': f1_score(y_test, y_pred, zero_division=0)
        }
        
        print(f"\n{model_name} Performance:")
        print(f"   Accuracy:  {metrics['accuracy']:.4f}")
        print(f"   Precision: {metrics['precision']:.4f}")
        print(f"   Recall:    {metrics['recall']:.4f}")
        print(f"   F1-Score:  {metrics['f1']:.4f}")
        
        # Confusion Matrix
        cm = confusion_matrix(y_test, y_pred)
        print(f"   Confusion Matrix:")
        print(f"   [[TN={cm[0,0]:>4}, FP={cm[0,1]:>4}]]")
        print(f"   [[FN={cm[1,0]:>4}, TP={cm[1,1]:>4}]]")
        
        # Classification Report
        print(f"\n   Detailed Report:")
        print(classification_report(y_test, y_pred, target_names=['Normal', 'Attack'], 
                                  digits=4, zero_division=0))
        
        return metrics
    
    def analyze_feature_importance(self, rf_model):
        """Analyze feature importance"""
        importance = rf_model.feature_importances_
        feature_importance = pd.DataFrame({
            'feature': self.feature_columns,
            'importance': importance
        }).sort_values('importance', ascending=False)
        
        print(f"\nFeature Importance:")
        for i, (_, row) in enumerate(feature_importance.iterrows(), 1):
            print(f"   {i}. {row['feature']:<20} {row['importance']:.4f}")
        
        # Save feature importance
        feature_importance.to_csv('data/models/feature_importance.csv', index=False)
        
        return feature_importance
    
    def save_models(self):
        """Save trained models and preprocessors"""
        print(f"\nSaving models...")
        
        with open('data/models/decision_tree.pkl', 'wb') as f:
            pickle.dump(self.models['decision_tree'], f)
        
        with open('data/models/random_forest.pkl', 'wb') as f:
            pickle.dump(self.models['random_forest'], f)
        
        with open('data/models/encoders.pkl', 'wb') as f:
            pickle.dump(self.encoders, f)
        
        with open('data/models/scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        
        with open('data/models/feature_columns.pkl', 'wb') as f:
            pickle.dump(self.feature_columns, f)
        
        print("   Models saved successfully!")
    
    def save_evaluation_metrics(self, dt_metrics, rf_metrics, training_samples, original_df):
        """Save comprehensive evaluation metrics"""
        
        # Calculate additional stats for attack types if available
        attack_stats = {}
        if 'attack_type' in original_df.columns:
            attack_stats = original_df[original_df['label'] == 1]['attack_type'].value_counts().to_dict()
        
        metrics_data = {
            'timestamp': datetime.now().isoformat(),
            'dataset_info': {
                'source': 'Synthetic Balanced Dataset',
                'total_samples': len(original_df),
                'training_samples': training_samples,
                'features_count': len(self.feature_columns),
                'class_distribution': original_df['label'].value_counts().to_dict(),
                'attack_type_distribution': attack_stats
            },
            'features': {
                'feature_columns': self.feature_columns,
                'categorical_encoders': list(self.encoders.keys())
            },
            'models': {
                'decision_tree': dt_metrics,
                'random_forest': rf_metrics
            },
            'training_parameters': {
                'test_size': 0.2,
                'random_state': 42,
                'dt_max_depth': 10,
                'rf_n_estimators': 100,
                'rf_max_depth': 10
            }
        }
        
        with open('data/models/model_metrics.json', 'w') as f:
            json.dump(metrics_data, f, indent=2, default=str)
        
        print("   Metrics saved to data/models/model_metrics.json")

def main():
    print("ROGUE AP DETECTION MODEL TRAINER")
    print("=" * 50)
    
    trainer = RogueAPTrainer()
    
    try:
        dt_metrics, rf_metrics = trainer.train_models()
        
        print(f"\nTRAINING SUMMARY:")
        print(f"Decision Tree F1-Score: {dt_metrics['f1']:.4f}")
        print(f"Random Forest F1-Score: {rf_metrics['f1']:.4f}")
        
        if rf_metrics['f1'] > dt_metrics['f1']:
            print(f"Random Forest performs better!")
        else:
            print(f"Decision Tree performs better!")
            
        print(f"\nModels saved and ready for use in your application!")
            
    except Exception as e:
        print(f"Training failed: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()