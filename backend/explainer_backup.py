import numpy as np
import pandas as pd
import shap
import joblib
from pathlib import Path
from functools import lru_cache
import hashlib
import json

class AWIDExplainer:
    """
    Enhanced Explainability Module for AWID-2 Threat Detection
    
    Features:
    - SHAP-based explanations with intelligent fallbacks
    - Feature importance caching for performance
    - Attack-specific pattern detection
    - Feature interaction analysis
    - Confidence interpretation
    - Comparative explanations (why A vs B)
    """
    
    def __init__(self, model_path="data/models/random_forest_model.pkl"):
        self.model = joblib.load(model_path)
        self.feature_names = None
        self.explainer = None
        self.global_feature_importance = None
        self.explanation_cache = {}  # Cache for similar packets
        
        # Enhanced feature descriptions with context
        self.feature_descriptions = {
            'frame.len': {
                'name': 'Packet Size',
                'context': 'Larger packets may indicate data exfiltration or injection',
                'normal_range': (60, 1500),
                'threat_indicators': {
                    'low': 'Fragmented attack packets',
                    'high': 'Bulk data transfer or flooding'
                }
            },
            'radiotap.dbm_antsignal': {
                'name': 'Signal Strength',
                'context': 'Abnormal signal strength suggests proximity anomalies',
                'normal_range': (-80, -30),
                'threat_indicators': {
                    'low': 'Distant attacker or weak signal spoofing',
                    'high': 'Very close proximity - potential evil twin'
                }
            },
            'wlan.duration': {
                'name': 'Transmission Duration',
                'context': 'Duration anomalies indicate timing-based attacks',
                'normal_range': (0, 1000),
                'threat_indicators': {
                    'high': 'Channel occupation attack or DoS attempt'
                }
            },
            'wlan.sa': {
                'name': 'Source MAC Address',
                'context': 'Source address patterns reveal spoofing',
                'threat_indicators': {
                    'unusual': 'MAC address spoofing or randomization'
                }
            },
            'wlan.da': {
                'name': 'Destination MAC Address',
                'context': 'Destination patterns indicate targeting',
                'threat_indicators': {
                    'broadcast': 'Broadcast flooding attack',
                    'targeted': 'Targeted impersonation'
                }
            },
            'wlan.bssid': {
                'name': 'Access Point ID',
                'context': 'BSSID mismatches reveal rogue APs',
                'threat_indicators': {
                    'mismatch': 'Rogue AP or evil twin detected'
                }
            },
            'wlan.frag': {
                'name': 'Fragmentation Count',
                'context': 'Excessive fragmentation hides attack payloads',
                'normal_range': (0, 5),
                'threat_indicators': {
                    'high': 'Fragmentation attack or evasion technique'
                }
            },
            'wlan.seq': {
                'name': 'Sequence Number',
                'context': 'Sequence anomalies indicate replay or injection',
                'normal_range': (0, 4096),
                'threat_indicators': {
                    'jumps': 'Frame injection attack',
                    'repeats': 'Replay attack'
                }
            }
        }
        
        # Attack-specific pattern signatures (enhanced)
        self.attack_signatures = {
            'injection': {
                'primary_features': ['wlan.seq', 'wlan.frag', 'frame.len'],
                'patterns': [
                    {
                        'name': 'Rapid Sequence Increments',
                        'check': lambda f: f.get('wlan.seq', 0) > 4000,
                        'severity': 'high',
                        'description': 'Abnormally high sequence numbers suggest frame injection'
                    },
                    {
                        'name': 'Fragmentation Abuse',
                        'check': lambda f: f.get('wlan.frag', 0) > 10,
                        'severity': 'high',
                        'description': 'Excessive fragmentation used to evade detection'
                    },
                    {
                        'name': 'Unusual Packet Sizes',
                        'check': lambda f: f.get('frame.len', 0) > 2000 or f.get('frame.len', 0) < 20,
                        'severity': 'medium',
                        'description': 'Abnormal packet size inconsistent with legitimate traffic'
                    }
                ]
            },
            'flooding': {
                'primary_features': ['frame.len', 'wlan.duration', 'radiotap.dbm_antsignal'],
                'patterns': [
                    {
                        'name': 'Large Packet Flooding',
                        'check': lambda f: f.get('frame.len', 0) > 1800,
                        'severity': 'high',
                        'description': 'Large packets used to overwhelm network capacity'
                    },
                    {
                        'name': 'Extended Transmission Duration',
                        'check': lambda f: f.get('wlan.duration', 0) > 2000,
                        'severity': 'high',
                        'description': 'Prolonged channel occupation causing denial of service'
                    },
                    {
                        'name': 'Broadcast Storm',
                        'check': lambda f: self._is_broadcast_mac(f.get('wlan.da')),
                        'severity': 'high',
                        'description': 'Broadcast flooding detected'
                    }
                ]
            },
            'impersonation': {
                'primary_features': ['wlan.sa', 'wlan.bssid', 'radiotap.dbm_antsignal'],
                'patterns': [
                    {
                        'name': 'MAC Address Spoofing',
                        'check': lambda f: self._suspicious_mac_pattern(f.get('wlan.sa')),
                        'severity': 'high',
                        'description': 'Source MAC address exhibits spoofing characteristics'
                    },
                    {
                        'name': 'Signal Strength Anomaly',
                        'check': lambda f: f.get('radiotap.dbm_antsignal', 0) > -20 or f.get('radiotap.dbm_antsignal', 0) < -90,
                        'severity': 'medium',
                        'description': 'Abnormal signal strength suggests impersonation attempt'
                    },
                    {
                        'name': 'BSSID Mismatch',
                        'check': lambda f: f.get('wlan.bssid') != f.get('wlan.sa'),
                        'severity': 'high',
                        'description': 'BSSID inconsistency indicates rogue access point'
                    }
                ]
            }
        }
    
    def _is_broadcast_mac(self, mac):
        """Check if MAC address is broadcast"""
        if not mac:
            return False
        return str(mac).upper() in ['FF:FF:FF:FF:FF:FF', 'FFFFFFFFFFFF']
    
    def _suspicious_mac_pattern(self, mac):
        """Detect suspicious MAC address patterns"""
        if not mac:
            return False
        mac_str = str(mac).replace(':', '').upper()
        # Check for common spoofing patterns
        suspicious_patterns = [
            mac_str.startswith('00' * 3),  # All zeros
            mac_str.endswith('FF' * 3),    # All F's
            len(set(mac_str)) < 4          # Too few unique characters
        ]
        return any(suspicious_patterns)
    
    def initialize_explainer(self, sample_data):
        """
        Initialize SHAP explainer with sample data
        
        Args:
            sample_data: DataFrame of sample features for background
        """
        print("🔍 Initializing Enhanced SHAP Explainer...")
        
        try:
            # Extract Random Forest model from pipeline
            if hasattr(self.model, 'named_steps'):
                print("📦 Extracting Random Forest from pipeline...")
                possible_names = ['classifier', 'model', 'randomforest', 'rf', 'estimator', 'random_forest_model']
                
                rf_model = None
                for name in possible_names:
                    if name in self.model.named_steps:
                        rf_model = self.model.named_steps[name]
                        print(f"✅ Found model at: '{name}'")
                        break
                
                if rf_model is None:
                    steps = list(self.model.named_steps.keys())
                    if steps:
                        rf_model = self.model.named_steps[steps[-1]]
                        print(f"✅ Using last step: '{steps[-1]}'")
                
                if rf_model is None:
                    raise ValueError("Could not extract model from pipeline")
            else:
                rf_model = self.model
                print("✅ Direct Random Forest model")
            
            if not hasattr(rf_model, 'estimators_'):
                raise ValueError(f"Model type {type(rf_model)} is not tree-based")
            
            print(f"🌲 Model: {type(rf_model).__name__} with {len(rf_model.estimators_)} trees")
            
            # Create SHAP explainer with optimized background
            background = shap.sample(sample_data, min(100, len(sample_data)))
            self.explainer = shap.TreeExplainer(rf_model, background)
            self.feature_names = sample_data.columns.tolist()
            
            # Cache global feature importance
            self.global_feature_importance = self._calculate_global_importance(rf_model)
            
            print("✅ Enhanced SHAP explainer initialized")
            return True
            
        except Exception as e:
            print(f"⚠️ SHAP initialization failed: {e}")
            print("📝 Using feature importance fallback")
            self.explainer = None
            self.feature_names = sample_data.columns.tolist() if hasattr(sample_data, 'columns') else None
            return False
    
    def _calculate_global_importance(self, model):
        """Calculate and cache global feature importance"""
        try:
            importances = model.feature_importances_
            importance_dict = {
                name: float(imp) 
                for name, imp in zip(self.feature_names, importances)
            }
            return dict(sorted(importance_dict.items(), key=lambda x: x[1], reverse=True))
        except:
            return {}
    
    def _get_packet_hash(self, feature_values):
        """Generate hash for caching similar packets"""
        try:
            if isinstance(feature_values, dict):
                value_str = json.dumps(feature_values, sort_keys=True)
            else:
                value_str = str(feature_values.tolist() if hasattr(feature_values, 'tolist') else feature_values)
            
            return hashlib.md5(value_str.encode()).hexdigest()[:16]
        except:
            return None
    
    def explain_prediction(self, feature_values, feature_names=None, actual_prediction=None, attack_type=None):
        """
        Generate comprehensive explanation for a prediction
        
        Args:
            feature_values: Feature values for the packet
            feature_names: Optional list of feature names
            actual_prediction: Boolean - True if threat, False if normal
            attack_type: Optional specific attack type ('injection', 'flooding', 'impersonation')
        
        Returns:
            dict with detailed explanation
        """
        # Check cache first
        packet_hash = self._get_packet_hash(feature_values)
        if packet_hash and packet_hash in self.explanation_cache:
            print(f"📦 Using cached explanation for similar packet")
            return self.explanation_cache[packet_hash]
        
        # Generate explanation
        if self.explainer is None:
            explanation = self._fallback_explanation(feature_values, feature_names, actual_prediction)
        else:
            explanation = self._shap_explanation(feature_values, feature_names, actual_prediction)
        
        # Enhance with attack-specific analysis ONLY if it's a threat
        if actual_prediction and attack_type:
            explanation = self._add_attack_specific_analysis(explanation, feature_values, attack_type)
        
        # Add confidence interpretation
        explanation = self._interpret_confidence(explanation, feature_values)
        
        # Cache the explanation
        if packet_hash:
            self.explanation_cache[packet_hash] = explanation
            # Limit cache size
            if len(self.explanation_cache) > 500:
                # Remove oldest entries
                self.explanation_cache.pop(next(iter(self.explanation_cache)))
        
        return explanation
    
    def _shap_explanation(self, feature_values, feature_names, actual_prediction):
        """Generate SHAP-based explanation (existing logic enhanced)"""
        try:
            # Prepare data
            if isinstance(feature_values, dict):
                feature_names = list(feature_values.keys())
                feature_values = np.array(list(feature_values.values()), dtype=np.float64).reshape(1, -1)
            elif hasattr(feature_values, 'values'):
                if feature_names is None:
                    feature_names = feature_values.index.tolist()
                feature_values = feature_values.values.astype(np.float64).reshape(1, -1)
            elif isinstance(feature_values, np.ndarray):
                feature_values = feature_values.astype(np.float64)
                if len(feature_values.shape) == 1:
                    feature_values = feature_values.reshape(1, -1)
            else:
                feature_values = np.array(feature_values, dtype=np.float64).reshape(1, -1)
            
            n_features = feature_values.shape[1]
            print(f"🔍 Generating SHAP for {n_features} features...")
            
            # Get SHAP values
            shap_values = self.explainer.shap_values(feature_values)
            
            # Handle multi-class output
            shap_values_single = self._extract_threat_shap_values(shap_values)
            
            if shap_values_single.shape[0] != n_features:
                raise ValueError(f"SHAP shape mismatch: {shap_values_single.shape[0]} vs {n_features}")
            
            # Get base value
            base_value = self._extract_base_value(self.explainer.expected_value)
            
            print(f"✅ SHAP complete: shape={shap_values_single.shape}, base={base_value:.4f}")
            
            # Create detailed explanation
            explanation = self._create_detailed_explanation(
                shap_values_single,
                feature_values[0],
                feature_names or self.feature_names,
                actual_prediction,
                base_value
            )
            
            return explanation
            
        except Exception as e:
            print(f"⚠️ SHAP explanation failed: {e}")
            import traceback
            traceback.print_exc()
            return self._fallback_explanation(feature_values, feature_names, actual_prediction)
    
    def _extract_threat_shap_values(self, shap_values):
        """Extract SHAP values for threat class from multi-class output"""
        if isinstance(shap_values, list):
            if len(shap_values) == 2:
                return shap_values[1][0]  # Binary: threat class
            elif len(shap_values) == 4:
                # Multi-class: sum attack classes
                return np.sum([shap_values[i][0] for i in range(1, 4)], axis=0)
            else:
                return shap_values[-1][0]
        elif len(shap_values.shape) == 3:
            if shap_values.shape[2] == 2:
                return shap_values[0, :, 1]
            elif shap_values.shape[2] == 4:
                return np.sum(shap_values[0, :, 1:], axis=1)
            else:
                return shap_values[0, :, -1]
        elif len(shap_values.shape) == 2:
            if shap_values.shape[1] == 2:
                return shap_values[:, 1]
            elif shap_values.shape[1] == 4:
                return np.sum(shap_values[:, 1:], axis=1)
            else:
                return shap_values[:, -1]
        else:
            return shap_values
    
    def _extract_base_value(self, expected_value):
        """Extract base value from expected value"""
        if isinstance(expected_value, (list, np.ndarray)):
            if len(expected_value) == 2:
                return expected_value[1]
            elif len(expected_value) == 4:
                return np.mean(expected_value[1:])
            else:
                return expected_value[-1]
        return expected_value
    
    def _create_detailed_explanation(self, shap_values, feature_values, feature_names, 
                                     actual_prediction, base_value):
        """Create comprehensive explanation with enhanced context"""
        try:
            # Ensure arrays are clean
            shap_values = np.array(shap_values).flatten()
            feature_values = np.array(feature_values).flatten()
            
            min_len = min(len(shap_values), len(feature_values))
            shap_values = shap_values[:min_len]
            feature_values = feature_values[:min_len]
            
            if feature_names:
                feature_names = feature_names[:min_len] if len(feature_names) > min_len else feature_names + [f"Feature_{i}" for i in range(len(feature_names), min_len)]
            else:
                feature_names = [f"Feature_{i}" for i in range(min_len)]
            
            # Filter valid values
            abs_shap = np.abs(shap_values)
            valid_indices = np.isfinite(abs_shap) & np.isfinite(feature_values)
            
            if not np.any(valid_indices):
                raise ValueError("No valid features found")
            
            # Get top features by SHAP importance
            valid_abs_shap = abs_shap[valid_indices]
            valid_feature_indices = np.where(valid_indices)[0]
            sorted_indices = np.argsort(valid_abs_shap)[::-1]
            
            top_features = []
            for i in sorted_indices[:5]:
                try:
                    idx = valid_feature_indices[i]
                    feature_name = feature_names[idx]
                    shap_value = float(shap_values[idx])
                    feature_value = float(feature_values[idx])
                    
                    # Get feature context
                    feature_info = self.feature_descriptions.get(feature_name, {})
                    readable_name = feature_info.get('name', feature_name.replace('_', ' ').title())
                    context = feature_info.get('context', '')
                    
                    # Determine contribution
                    contribution = "increases" if shap_value > 0 else "decreases"
                    impact = abs(shap_value)
                    
                    # Format value
                    value_str = f"{feature_value:.4f}" if abs(feature_value) < 0.01 else f"{feature_value:.2f}" if abs(feature_value) < 1 else f"{feature_value:.1f}"
                    
                    # Build detailed explanation
                    explanation_text = f"{readable_name} (value: {value_str}) {contribution} threat score by {impact:.3f}"
                    
                    # Add context if available
                    if context:
                        explanation_text += f" — {context}"
                    
                    # Check for anomalies
                    anomaly = self._check_feature_anomaly(feature_name, feature_value, feature_info)
                    if anomaly:
                        explanation_text += f" ⚠️ {anomaly}"
                    
                    top_features.append({
                        'feature': feature_name,
                        'readable_name': readable_name,
                        'value': feature_value,
                        'shap_value': shap_value,
                        'contribution': contribution,
                        'impact': impact,
                        'explanation': explanation_text,
                        'context': context,
                        'anomaly': anomaly
                    })
                except Exception as e:
                    print(f"⚠️ Error processing feature {i}: {e}")
                    continue
            
            if not top_features:
                raise ValueError("No valid features processed")
            
            # Detect patterns ONLY if it's a threat
            patterns = []
            if actual_prediction:
                patterns = self._detect_comprehensive_patterns(feature_values, feature_names)
            
            # Determine threat status
            is_threat = actual_prediction if actual_prediction is not None else (sum([f['shap_value'] for f in top_features if f['shap_value'] > 0]) > abs(sum([f['shap_value'] for f in top_features if f['shap_value'] < 0])))
            
            # Generate smart summary
            summary = self._generate_smart_summary(top_features, patterns, is_threat)
            
            return {
                'top_features': top_features,
                'patterns_detected': patterns,
                'summary': summary,
                'is_threat': is_threat,
                'confidence_factors': {
                    'threat_indicators': float(sum([f['shap_value'] for f in top_features if f['shap_value'] > 0])),
                    'normal_indicators': float(abs(sum([f['shap_value'] for f in top_features if f['shap_value'] < 0])))
                },
                'base_value': float(base_value),
                'method': 'shap_enhanced'
            }
            
        except Exception as e:
            print(f"⚠️ Error creating explanation: {e}")
            import traceback
            traceback.print_exc()
            
            return {
                'top_features': [],
                'patterns_detected': [],
                'summary': 'Classification completed. Detailed explanation unavailable.',
                'method': 'error_fallback',
                'error': str(e)
            }
    
    def _check_feature_anomaly(self, feature_name, feature_value, feature_info):
        """Check if feature value is anomalous"""
        if not feature_info:
            return None
        
        normal_range = feature_info.get('normal_range')
        threat_indicators = feature_info.get('threat_indicators', {})
        
        if normal_range:
            min_val, max_val = normal_range
            if feature_value < min_val:
                return threat_indicators.get('low', 'Below normal range')
            elif feature_value > max_val:
                return threat_indicators.get('high', 'Above normal range')
        
        return None
    
    def _detect_comprehensive_patterns(self, feature_values, feature_names):
        """Enhanced pattern detection with attack-specific logic"""
        patterns = []
        features_dict = dict(zip(feature_names, feature_values))
        
        # Generic pattern detection
        patterns.extend(self._detect_generic_patterns(features_dict))
        
        # Attack-specific pattern detection
        for attack_type, signature in self.attack_signatures.items():
            attack_patterns = self._detect_attack_patterns(features_dict, attack_type, signature)
            patterns.extend(attack_patterns)
        
        return patterns
    
    def _detect_generic_patterns(self, features):
        """Detect generic attack patterns"""
        patterns = []
        
        # High fragmentation
        frag_val = features.get('wlan.frag', 0)
        if frag_val > 5:
            patterns.append({
                'pattern': 'high_fragmentation',
                'description': f'Excessive fragmentation detected ({frag_val} fragments)',
                'severity': 'high' if frag_val > 10 else 'medium'
            })
        
        # Signal strength anomaly
        signal = features.get('radiotap.dbm_antsignal', 0)
        if signal < -80 or signal > -20:
            patterns.append({
                'pattern': 'signal_anomaly',
                'description': f'Abnormal signal strength: {signal} dBm',
                'severity': 'medium'
            })
        
        # Sequence number anomaly
        seq = features.get('wlan.seq', 0)
        if seq > 4000:
            patterns.append({
                'pattern': 'sequence_anomaly',
                'description': f'Unusually high sequence number: {seq}',
                'severity': 'high'
            })
        
        # Large packet size
        frame_len = features.get('frame.len', 0)
        if frame_len > 2000:
            patterns.append({
                'pattern': 'oversized_packet',
                'description': f'Large packet size: {frame_len} bytes',
                'severity': 'medium'
            })
        
        return patterns
    
    def _detect_attack_patterns(self, features, attack_type, signature):
        """Detect attack-specific patterns"""
        patterns = []
        
        for pattern_def in signature['patterns']:
            try:
                if pattern_def['check'](features):
                    patterns.append({
                        'pattern': f"{attack_type}_{pattern_def['name'].lower().replace(' ', '_')}",
                        'description': pattern_def['description'],
                        'severity': pattern_def['severity'],
                        'attack_type': attack_type
                    })
            except Exception as e:
                print(f"⚠️ Pattern check failed for {pattern_def['name']}: {e}")
                continue
        
        return patterns
    
    def _add_attack_specific_analysis(self, explanation, feature_values, attack_type):
        """Add attack-type-specific insights"""
        if attack_type not in self.attack_signatures:
            return explanation
        
        signature = self.attack_signatures[attack_type]
        primary_features = signature['primary_features']
        
        # Add attack-specific context
        explanation['attack_analysis'] = {
            'attack_type': attack_type,
            'primary_indicators': [],
            'recommendation': self._get_mitigation_recommendation(attack_type)
        }
        
        # Analyze primary features for this attack type
        features_dict = self._to_feature_dict(feature_values)
        
        for feature_name in primary_features:
            if feature_name in features_dict:
                value = features_dict[feature_name]
                feature_info = self.feature_descriptions.get(feature_name, {})
                
                explanation['attack_analysis']['primary_indicators'].append({
                    'feature': feature_name,
                    'value': value,
                    'importance': 'Critical indicator for this attack type',
                    'context': feature_info.get('context', '')
                })
        
        return explanation
    
    def _to_feature_dict(self, feature_values):
        """Convert feature values to dictionary"""
        if isinstance(feature_values, dict):
            return feature_values
        elif hasattr(feature_values, 'to_dict'):
            return feature_values.to_dict()
        elif self.feature_names and hasattr(feature_values, '__iter__'):
            return dict(zip(self.feature_names, feature_values))
        return {}
    
    def _get_mitigation_recommendation(self, attack_type):
        """Get mitigation recommendations for attack type"""
        recommendations = {
            'injection': 'Enable frame injection detection, monitor sequence number patterns, implement strict MAC filtering',
            'flooding': 'Apply rate limiting, configure QoS policies, enable flood protection mechanisms',
            'impersonation': 'Implement WPA3-Enterprise with certificate validation, enable rogue AP detection, use 802.1X authentication'
        }
        return recommendations.get(attack_type, 'Apply general security hardening measures')
    
    def _interpret_confidence(self, explanation, feature_values):
        """Add confidence interpretation to explanation"""
        try:
            # Calculate confidence metrics
            threat_score = explanation.get('confidence_factors', {}).get('threat_indicators', 0)
            normal_score = explanation.get('confidence_factors', {}).get('normal_indicators', 0)
            
            total_score = abs(threat_score) + abs(normal_score)
            confidence_level = abs(threat_score - normal_score) / total_score if total_score > 0 else 0
            
            # Interpret confidence
            if confidence_level > 0.8:
                confidence_text = "Very High - Strong evidence supports this classification"
            elif confidence_level > 0.6:
                confidence_text = "High - Clear indicators present"
            elif confidence_level > 0.4:
                confidence_text = "Moderate - Some ambiguity in features"
            elif confidence_level > 0.2:
                confidence_text = "Low - Weak signals, borderline case"
            else:
                confidence_text = "Very Low - Highly uncertain classification"
            
            explanation['confidence_interpretation'] = {
                'level': confidence_level,
                'description': confidence_text,
                'reliability': 'reliable' if confidence_level > 0.6 else 'uncertain'
            }
            
        except Exception as e:
            print(f"⚠️ Confidence interpretation failed: {e}")
        
        return explanation
    
    def _generate_smart_summary(self, top_features, patterns, is_threat):
        """Generate intelligent, context-aware summary"""
        if is_threat:
            summary = "⚠️ **Threat Detected** — "
            
            if not top_features:
                summary += "Suspicious network behavior detected. "
            else:
                threat_features = [f for f in top_features if f['shap_value'] > 0]
                
                if threat_features:
                    main_reason = threat_features[0]['readable_name']
                    summary += f"Primary indicator: {main_reason}. "
                    
                    if len(threat_features) > 1:
                        secondary = ", ".join([f['readable_name'] for f in threat_features[1:3]])
                        summary += f"Additional factors: {secondary}. "
                else:
                    summary += "Multiple behavioral indicators suggest malicious activity. "
            
            if patterns:
                high_severity = [p for p in patterns if p.get('severity') == 'high']
                if high_severity:
                    summary += f"Critical patterns: {', '.join([p['description'] for p in high_severity[:2]])}. "
                else:
                    summary += f"Attack patterns: {patterns[0]['description']}. "
        else:
            summary = "✅ **Normal Traffic** — "
            summary += "Packet characteristics match legitimate network behavior. "
            
            if top_features:
                normal_features = [f for f in top_features if f['shap_value'] < 0]
                
                if normal_features:
                    main_indicator = normal_features[0]['readable_name']
                    summary += f"Key indicators: {main_indicator} shows normal patterns."
                else:
                    summary += "All packet parameters within expected ranges."
        
        return summary
    
    def _fallback_explanation(self, feature_values, feature_names, actual_prediction):
        """Enhanced fallback explanation using global feature importance"""
        if not self.global_feature_importance:
            return {
                'error': 'No explanation method available',
                'summary': 'Classification completed without detailed explanation',
                'method': 'no_explainer'
            }
        
        # Get top features by global importance
        top_global = list(self.global_feature_importance.items())[:5]
        
        features_dict = self._to_feature_dict(feature_values)
        
        top_features = []
        for feature_name, importance in top_global:
            if feature_name in features_dict:
                value = features_dict[feature_name]
                feature_info = self.feature_descriptions.get(feature_name, {})
                
                top_features.append({
                    'feature': feature_name,
                    'readable_name': feature_info.get('name', feature_name),
                    'importance': float(importance),
                    'value': float(value),
                    'context': feature_info.get('context', '')
                })
        
        # Only detect patterns if it's a threat
        patterns = []
        if actual_prediction:
            patterns = self._detect_comprehensive_patterns(
                list(features_dict.values()),
                list(features_dict.keys())
            )
        
        is_threat = actual_prediction if actual_prediction is not None else False
        
        return {
            'top_features': top_features,
            'patterns_detected': patterns,
            'summary': f"Classification based on {len(top_features)} key features. " + 
                      ("Threat indicators detected." if is_threat else "Normal traffic patterns observed."),
            'method': 'global_importance_fallback',
            'confidence_interpretation': {
                'level': 0.5,
                'description': 'Moderate - Using global feature importance',
                'reliability': 'uncertain'
            }
        }
    
    def get_global_feature_importance(self, top_n=20):
        """Get global feature importance ranking"""
        if self.global_feature_importance:
            items = list(self.global_feature_importance.items())[:top_n]
        else:
            # Fallback to model's feature importances
            try:
                if hasattr(self.model, 'feature_importances_'):
                    importances = self.model.feature_importances_
                elif hasattr(self.model, 'named_steps'):
                    importances = self.model.named_steps['classifier'].feature_importances_
                else:
                    return []
                
                items = list(zip(self.feature_names or [], importances))[:top_n]
            except:
                return []
        
        # Enhance with descriptions
        enhanced_importance = []
        for name, imp in items:
            feature_info = self.feature_descriptions.get(name, {})
            enhanced_importance.append({
                'feature': name,
                'readable_name': feature_info.get('name', name),
                'importance': float(imp),
                'context': feature_info.get('context', 'Feature impact on classification')
            })
        
        return enhanced_importance
    
    def compare_predictions(self, packet_a, packet_b, label_a='Packet A', label_b='Packet B'):
        """
        Compare two predictions to explain why they differ
        
        Args:
            packet_a: Feature values for first packet
            packet_b: Feature values for second packet
            label_a: Label for first packet
            label_b: Label for second packet
        
        Returns:
            Comparative explanation
        """
        exp_a = self.explain_prediction(packet_a)
        exp_b = self.explain_prediction(packet_b)
        
        # Find key differences
        features_a = {f['feature']: f for f in exp_a.get('top_features', [])}
        features_b = {f['feature']: f for f in exp_b.get('top_features', [])}
        
        differences = []
        for feature in set(features_a.keys()) | set(features_b.keys()):
            val_a = features_a.get(feature, {}).get('value', 0)
            val_b = features_b.get(feature, {}).get('value', 0)
            
            if abs(val_a - val_b) > 0.1:  # Significant difference
                differences.append({
                    'feature': feature,
                    'readable_name': self.feature_descriptions.get(feature, {}).get('name', feature),
                    f'{label_a}_value': val_a,
                    f'{label_b}_value': val_b,
                    'difference': abs(val_a - val_b)
                })
        
        # Sort by difference magnitude
        differences.sort(key=lambda x: x['difference'], reverse=True)
        
        return {
            'comparison': differences[:5],
            'explanation_a': exp_a,
            'explanation_b': exp_b,
            'summary': f"Key differences: {len(differences)} features show significant variation between {label_a} and {label_b}"
        }