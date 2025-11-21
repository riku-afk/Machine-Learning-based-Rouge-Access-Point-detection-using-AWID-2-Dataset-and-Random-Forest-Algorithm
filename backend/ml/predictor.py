import pickle
import pandas as pd
import numpy as np
import os
import warnings
from datetime import datetime

# Suppress sklearn feature name warnings
warnings.filterwarnings('ignore', message='X does not have valid feature names')

class RogueAPPredictor:
    def __init__(self):
        self.models = {}
        self.encoders = {}
        self.scaler = None
        self.feature_columns = None
        self.numerical_features = []
        self.categorical_features = []
        self.load_models()
    
    def load_models(self):
        """Load trained models and preprocessors"""
        try:
            with open('data/models/random_forest_model.pkl', 'rb') as f:
                self.models['random_forest'] = pickle.load(f)
            
            # Load encoders and scaler
            with open('data/models/imputer.pkl', 'rb') as f:
                self.encoders = pickle.load(f)
            
            # Load feature columns and preprocessing info
            try:
                with open('data/models/feature_columns.pkl', 'rb') as f:
                    preprocessing_info = pickle.load(f)
                    
                if isinstance(preprocessing_info, dict):
                    self.feature_columns = preprocessing_info['feature_columns']
                    self.numerical_features = preprocessing_info.get('numerical_features', [])
                    self.categorical_features = preprocessing_info.get('categorical_features', [])
                else:
                    # Fallback for old format
                    self.feature_columns = preprocessing_info
                    
            except FileNotFoundError:
                print("Warning: feature_columns.pkl not found. Using fallback feature set.")
                # Fallback to basic features
                self.feature_columns = ['rssi', 'rtt', 'frequency', 'channel', 'encryption_encoded', 'vendor_encoded']
            
            print(f"Models loaded successfully! Features: {len(self.feature_columns)}")
            
        except FileNotFoundError as e:
            print(f"Model files not found: {e}")
            print("Please run the trainer first to generate models.")
            raise
    
    def preprocess_input(self, data):
        """Preprocess input data for prediction - handles both simple and complex AWID features"""
        # Create a copy to avoid modifying original data
        processed_data = data.copy()
        
        # Handle simple API inputs by mapping to AWID-style features
        simplified_mapping = self._map_simple_to_awid_features(processed_data)
        processed_data.update(simplified_mapping)
        
        # Encode categorical variables
        for col in self.categorical_features:
            base_col = col.replace('_encoded', '')
            if base_col in processed_data:
                try:
                    # Handle unknown categories
                    if base_col in self.encoders:
                        value = str(processed_data[base_col])
                        if value not in self.encoders[base_col].classes_:
                            print(f"Warning: Unknown {base_col} '{value}', using default encoding")
                            value = str(self.encoders[base_col].classes_[0])  # Use first class as default
                        
                        processed_data[col] = self.encoders[base_col].transform([value])[0]
                except Exception as e:
                    print(f"Error encoding {base_col}: {e}")
                    processed_data[col] = 0  # Default encoding
        
        # Create feature vector with all required features
        feature_data = {}
        for col in self.feature_columns:
            if col in processed_data:
                feature_data[col] = processed_data[col]
            else:
                # Use intelligent defaults based on feature type
                feature_data[col] = self._get_default_value(col)
        
        # Convert to DataFrame to preserve feature names
        feature_df = pd.DataFrame([feature_data], columns=self.feature_columns)
        
        # Scale features
        feature_vector = self.scaler.transform(feature_df)
        
        return feature_vector
    
    def _map_simple_to_awid_features(self, data):
        """Map simple API inputs to AWID-style feature names"""
        current_time = datetime.now().timestamp()
        mapping = {}
        
        # Map basic features to AWID equivalents
        if 'rssi' in data:
            mapping.update({
                'radiotap.dbm_antsignal': data['rssi'],
                'wlan_radio.signal_dbm': data['rssi']
            })
        
        if 'frequency' in data:
            freq = data['frequency']
            if freq == 2.4:
                mapping['radiotap.channel.freq'] = 2412  # Channel 1 frequency
                mapping['wlan_radio.frequency'] = 2412
            elif freq == 5.0:
                mapping['radiotap.channel.freq'] = 5180  # Channel 36 frequency  
                mapping['wlan_radio.frequency'] = 5180
        
        if 'channel' in data:
            mapping['wlan_radio.channel'] = data['channel']
        
        # Add timestamp-based features
        mapping.update({
            'frame.time_epoch': current_time,
            'radiotap.timestamp.ts': int(current_time * 1000000),
            'wlan_radio.timestamp': current_time,
            'wlan_radio.start_tsf': int(current_time * 1000000),
            'wlan_radio.end_tsf': int(current_time * 1000000) + 1000
        })
        
        # Add frame and packet features
        mapping.update({
            'frame.number': 1,
            'frame.len': 128,
            'wlan.duration': 314,
            'wlan_radio.duration': 52,
            'wlan_radio.data_rate': 24000000,
            'wlan.seq': 1234,
            'radiotap.length': 24,
            'radiotap.datarate': 24.0,
            'radiotap.present.tsft': 1
        })
        
        return mapping
    
    def _get_default_value(self, feature_name):
        """Get intelligent default values for missing features"""
        # Time-based features
        if 'time' in feature_name.lower() or 'timestamp' in feature_name.lower():
            if 'epoch' in feature_name.lower():
                return datetime.now().timestamp()
            elif 'tsf' in feature_name.lower() or 'ts' in feature_name.lower():
                return int(datetime.now().timestamp() * 1000000)
            else:
                return datetime.now().timestamp()
        
        # Signal strength features  
        if 'signal' in feature_name.lower() or 'dbm' in feature_name.lower():
            return -50  # Typical WiFi signal strength
        
        # Frequency features
        if 'freq' in feature_name.lower():
            return 2412  # Channel 1 frequency
        
        # Frame/packet size features
        if 'len' in feature_name.lower() or 'length' in feature_name.lower():
            return 128  # Typical frame size
        
        # Data rate features
        if 'rate' in feature_name.lower():
            return 24000000 if 'data_rate' in feature_name else 24.0
        
        # Duration features
        if 'duration' in feature_name.lower():
            return 52
        
        # Channel features
        if 'channel' in feature_name.lower():
            return 6  # Common channel
        
        # Sequence numbers
        if 'seq' in feature_name.lower():
            return 1234
        
        # Boolean/flag features
        if any(flag in feature_name.lower() for flag in ['present', 'flag', 'ess', 'ibss']):
            return 1
        
        # Default to 0 for unknown features
        return 0
    
    def predict_single(self, network_data):
        """Predict if a single network is a rogue AP"""
        try:
            # Preprocess input
            features = self.preprocess_input(network_data)
            
            # Get predictions from both models
            dt_prediction = self.models['decision_tree'].predict(features)[0]
            rf_prediction = self.models['random_forest'].predict(features)[0]
            
            # Get prediction probabilities for confidence
            dt_proba = self.models['decision_tree'].predict_proba(features)[0]
            rf_proba = self.models['random_forest'].predict_proba(features)[0]
            
            # Handle single-class predictions (common with problematic datasets)
            if len(dt_proba) == 1:
                dt_proba = np.array([0.5, 0.5]) if dt_prediction == 1 else np.array([0.5, 0.5])
            if len(rf_proba) == 1:
                rf_proba = np.array([0.5, 0.5]) if rf_prediction == 1 else np.array([0.5, 0.5])
            
            # Ensemble prediction (majority vote with Random Forest preference)
            if dt_prediction == rf_prediction:
                final_prediction = dt_prediction
                confidence = max(dt_proba[int(dt_prediction)], rf_proba[int(rf_prediction)])
            else:
                # If models disagree, prefer Random Forest (generally more robust)
                final_prediction = rf_prediction
                confidence = rf_proba[int(rf_prediction)]
            
            # Ensure confidence is reasonable (between 0.5 and 1.0)
            confidence = max(0.5, min(1.0, float(confidence)))
            
            result = {
                'prediction': int(final_prediction),  # 0: legitimate, 1: rogue
                'confidence': float(confidence),
                'dt_prediction': int(dt_prediction),
                'rf_prediction': int(rf_prediction),
                'dt_confidence': float(dt_proba[int(dt_prediction)] if len(dt_proba) > 1 else 0.5),
                'rf_confidence': float(rf_proba[int(rf_prediction)] if len(rf_proba) > 1 else 0.5),
                'risk_level': self.get_risk_level(final_prediction, confidence),
                'explanation': self.get_explanation(network_data, final_prediction, confidence)
            }
            
            return result
            
        except Exception as e:
            print(f"Prediction error: {e}")
            # Return safe default
            return {
                'prediction': 0,
                'confidence': 0.5,
                'dt_prediction': 0,
                'rf_prediction': 0,
                'dt_confidence': 0.5,
                'rf_confidence': 0.5,
                'risk_level': 'low',
                'explanation': f'Prediction failed: {str(e)}'
            }
    
    def get_risk_level(self, prediction, confidence):
        """Determine risk level based on prediction and confidence"""
        if prediction == 0:  # Legitimate
            return 'low'
        else:  # Rogue
            if confidence >= 0.8:
                return 'high'
            elif confidence >= 0.6:
                return 'medium'
            else:
                return 'low'
    
    def get_explanation(self, network_data, prediction, confidence):
        """Generate human-readable explanation for the prediction"""
        if prediction == 0:
            return f"Network appears legitimate with {confidence:.1%} confidence. Normal signal characteristics detected."
        else:
            risk_factors = []
            
            # Check for common rogue AP indicators
            if 'encryption' in network_data:
                if network_data['encryption'].lower() in ['open', 'wep']:
                    risk_factors.append("weak/no encryption")
            
            if 'rssi' in network_data:
                if network_data['rssi'] > -20 or network_data['rssi'] < -90:
                    risk_factors.append("unusual signal strength")
            
            if 'rtt' in network_data:
                if network_data.get('rtt', 0) > 100:
                    risk_factors.append("high response time")
            
            if 'vendor' in network_data:
                if network_data['vendor'].lower() in ['unknown', 'generic']:
                    risk_factors.append("unknown vendor")
            
            if 'ssid' in network_data:
                suspicious_names = ['free', 'wifi', 'guest', 'open', 'public']
                if any(name in network_data['ssid'].lower() for name in suspicious_names):
                    risk_factors.append("suspicious network name")
            
            if risk_factors:
                factors_text = ", ".join(risk_factors)
                return f"ROGUE AP detected with {confidence:.1%} confidence. Risk factors: {factors_text}."
            else:
                return f"ROGUE AP detected with {confidence:.1%} confidence based on learned patterns."
    
    def predict_batch(self, networks_data):
        """Predict multiple networks at once"""
        results = []
        for network in networks_data:
            result = self.predict_single(network)
            result['ssid'] = network.get('ssid', 'Unknown')
            results.append(result)
        
        return results
    
    def get_model_info(self):
        """Get information about loaded models"""
        if not self.models:
            return {"error": "No models loaded"}
        
        info = {
            "models_loaded": list(self.models.keys()),
            "feature_columns_count": len(self.feature_columns) if self.feature_columns else 0,
            "numerical_features_count": len(self.numerical_features),
            "categorical_features_count": len(self.categorical_features),
            "encoders": list(self.encoders.keys()),
            "scaler_loaded": self.scaler is not None,
            "feature_mapping": "AWID-compatible with API fallbacks"
        }
        
        return info

# Test function
def test_predictor():
    """Test the predictor with sample data"""
    predictor = RogueAPPredictor()
    
    # Test cases - both simple API format and complex AWID format
    test_cases = [
        {
            "ssid": "HomeWiFi_123",
            "rssi": -45,
            "rtt": 25.5,
            "encryption": "WPA2",
            "frequency": 2.4,
            "channel": 6,
            "vendor": "Cisco"
        },
        {
            "ssid": "FreeWiFi_Public",
            "rssi": -30,
            "rtt": 150.0,
            "encryption": "Open",
            "frequency": 2.4,
            "channel": 1,
            "vendor": "Unknown"
        }
    ]
    
    print("Testing AWID-compatible predictor with sample data:")
    print(f"Model info: {predictor.get_model_info()}")
    
    for i, test_case in enumerate(test_cases, 1):
        print(f"\nTest Case {i}: {test_case['ssid']}")
        result = predictor.predict_single(test_case)
        print(f"Prediction: {'ROGUE' if result['prediction'] == 1 else 'LEGITIMATE'}")
        print(f"Confidence: {result['confidence']:.1%}")
        print(f"Risk Level: {result['risk_level']}")
        print(f"Explanation: {result['explanation']}")

if __name__ == "__main__":
    test_predictor()