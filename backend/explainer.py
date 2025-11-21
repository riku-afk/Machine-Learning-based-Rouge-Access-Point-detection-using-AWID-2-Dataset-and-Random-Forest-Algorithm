import numpy as np
import pandas as pd
import shap
import joblib
from pathlib import Path

class AWIDExplainer:
    """
    Explainability module for AWID-2 threat detection
    Provides human-readable reasons for classifications
    """
    
    def __init__(self, model_path="data/models/random_forest_model.pkl"):
        self.model = joblib.load(model_path)
        self.feature_names = None
        self.explainer = None
        
        self.feature_descriptions = {
            # Frame characteristics
            'frame.len': 'Packet Size',
            'frame.time_delta': 'Time Between Packets',
            'frame.cap_len': 'Captured Packet Length',
            
            # Radiotap (physical layer)
            'radiotap.length': 'Radio Tap Header Length',
            'radiotap.datarate': 'Transmission Data Rate',
            'radiotap.dbm_antsignal': 'Signal Strength (dBm)',
            'radiotap.channel.freq': 'WiFi Channel Frequency',
            'radiotap.antenna': 'Antenna Identifier',
            'radiotap.flags.fcs': 'Frame Check Sequence Flag',
            'radiotap.flags.badfcs': 'Bad Frame Check Sequence',
            'radiotap.flags.frag': 'Fragmentation Flag',
            
            # WLAN frame control
            'wlan.fc.type': 'WiFi Frame Type',
            'wlan.fc.subtype': 'WiFi Frame Subtype',
            'wlan.fc.type_subtype': 'Combined Frame Type/Subtype',
            'wlan.fc.retry': 'Retry Flag (Retransmission)',
            'wlan.fc.pwrmgt': 'Power Management Flag',
            'wlan.fc.moredata': 'More Data Flag',
            'wlan.fc.protected': 'Protected Frame Flag',
            'wlan.fc.frag': 'Fragmentation Status',
            'wlan.fc.order': 'Strict Ordering Flag',
            
            # WLAN addressing
            'wlan.sa': 'Source MAC Address',
            'wlan.da': 'Destination MAC Address',
            'wlan.ta': 'Transmitter Address',
            'wlan.ra': 'Receiver Address',
            'wlan.bssid': 'Access Point BSSID',
            
            # WLAN sequence control
            'wlan.seq': 'Sequence Number',
            'wlan.frag': 'Fragment Number',
            'wlan.duration': 'Frame Duration',
            
            # Block Ack
            'wlan.bar.type': 'Block Ack Request Type',
            'wlan.ba.control.ackpolicy': 'Block Ack Policy',
            'wlan.ba.bm': 'Block Ack Bitmap',
            
            # Management frame fixed fields
            'wlan_mgt.fixed.capabilities.ess': 'Extended Service Set Capability',
            'wlan_mgt.fixed.capabilities.ibss': 'Independent BSS Capability',
            'wlan_mgt.fixed.capabilities.privacy': 'Privacy (Encryption) Capability',
            'wlan_mgt.fixed.capabilities.preamble': 'Short Preamble Capability',
            'wlan_mgt.fixed.capabilities.pbcc': 'PBCC Modulation Capability',
            'wlan_mgt.fixed.capabilities.short_slot_time': 'Short Slot Time Capability',
            'wlan_mgt.fixed.capabilities.apsd': 'Automatic Power Save Delivery',
            'wlan_mgt.fixed.capabilities.radio_measurement': 'Radio Measurement Capability',
            'wlan_mgt.fixed.capabilities.dsss_ofdm': 'DSSS-OFDM Capability',
            'wlan_mgt.fixed.capabilities.del_blk_ack': 'Delayed Block Ack Capability',
            'wlan_mgt.fixed.capabilities.imm_blk_ack': 'Immediate Block Ack Capability',
            'wlan_mgt.fixed.listen_ival': 'Listen Interval',
            'wlan_mgt.fixed.current_ap': 'Current AP Association',
            'wlan_mgt.fixed.status_code': 'Status Code',
            'wlan_mgt.fixed.reason_code': 'Reason Code (Deauth/Disassoc)',
            'wlan_mgt.fixed.timestamp': 'Timestamp',
            'wlan_mgt.fixed.beacon': 'Beacon Interval',
            'wlan_mgt.fixed.aid': 'Association ID',
            'wlan_mgt.fixed.auth.alg': 'Authentication Algorithm',
            'wlan_mgt.fixed.auth_seq': 'Authentication Sequence',
            'wlan_mgt.fixed.category_code': 'Action Frame Category',
            
            # Management tagged parameters
            'wlan_mgt.ssid': 'Network SSID',
            'wlan_mgt.ds.current_channel': 'Operating Channel',
            'wlan_mgt.tim.dtim_count': 'DTIM Count',
            'wlan_mgt.tim.dtim_period': 'DTIM Period',
            'wlan_mgt.country_info.environment': 'Country Environment',
            
            # RSN (security)
            'wlan_mgt.rsn.version': 'RSN Version',
            'wlan_mgt.rsn.gcs.type': 'Group Cipher Suite',
            'wlan_mgt.rsn.pcs.count': 'Pairwise Cipher Count',
            'wlan_mgt.rsn.akms.count': 'Authentication Key Management Count',
            'wlan_mgt.rsn.akms.type': 'AKM Suite Type',
            'wlan_mgt.rsn.capabilities.preauth': 'Pre-Authentication Capability',
            'wlan_mgt.rsn.capabilities.no_pairwise': 'No Pairwise Cipher',
            'wlan_mgt.rsn.capabilities.ptksa_replay_counter': 'PTK Replay Counter',
            'wlan_mgt.rsn.capabilities.gtksa_replay_counter': 'GTK Replay Counter',
            'wlan_mgt.rsn.capabilities.mfpr': 'Management Frame Protection Required',
            'wlan_mgt.rsn.capabilities.mfpc': 'Management Frame Protection Capable',
            
            # QoS
            'wlan.qos.tid': 'Traffic Identifier (QoS)',
            'wlan.qos.priority': 'QoS Priority',
            'wlan.qos.eosp': 'End of Service Period',
            'wlan.qos.ack': 'QoS Ack Policy',
            'wlan.qos.amsdupresent': 'A-MSDU Present',
            
            # Security/Encryption
            'wlan.wep.iv': 'WEP Initialization Vector',
            'wlan.wep.key': 'WEP Key Index',
            'wlan.tkip.extiv': 'TKIP Extended IV',
            'wlan.ccmp.extiv': 'CCMP Extended IV',
            
            # Data
            'data.len': 'Data Payload Length'
        }
        
        self.attack_patterns = {
            'excessive_fragmentation': {
                'description': 'Excessive packet fragmentation detected',
                'detail': 'Abnormally high fragmentation count indicates potential fragmentation attack. Attackers may deliberately fragment packets to evade intrusion detection systems (IDS), bypass firewall rules, or exploit buffer overflow vulnerabilities in packet reassembly logic. Normal WiFi traffic rarely exceeds 2-3 fragments per frame. Values above 5 suggest malicious intent, particularly when combined with rapid transmission rates. WiFi fragmentation splits large frames into smaller pieces for transmission, with each fragment carrying sequence and fragment numbers. Excessive fragmentation (>5 fragments) is rarely needed in modern WiFi networks with adaptive rate control and can be used in FragAttack vulnerabilities or resource exhaustion attacks.',
                'indicators': ['wlan.frag', 'wlan.fc.frag']
            },
            'abnormal_signal': {
                'description': 'Unusual signal strength pattern',
                'detail': 'Signal strength (RSSI) deviates significantly from expected ranges for legitimate network devices. Normal WiFi signals range from -30 dBm (very strong, close proximity) to -80 dBm (weak but usable). Signals weaker than -85 dBm suggest device spoofing from distant locations or signal interference, while unusually strong signals (>-10 dBm) indicate proximity-based attacks, high-gain antenna usage, or signal amplification attempts. Attackers may use abnormal signal levels to override legitimate access points, inject packets from unusual distances, or perform Evil Twin attacks with signal overpowering. The radiotap header captures RSSI at the physical layer, making it a reliable indicator of transmission anomalies.',
                'indicators': ['radiotap.dbm_antsignal']
            },
            'rapid_sequence': {
                'description': 'Rapid sequence number changes',
                'detail': 'WiFi sequence numbers increment sequentially for each transmitted frame from a given device (0-4095, then wraps). Abnormally high sequence numbers or rapid increments indicate packet injection attacks where an attacker crafts frames with manipulated sequence numbers to bypass duplicate detection mechanisms. Sequence numbers jumping by more than expected suggest frames are being injected into the network rather than originating from legitimate sources. This is a key indicator of frame injection, replay attacks, and man-in-the-middle attacks. The 802.11 Sequence Control field contains a 12-bit sequence number that should increment by 1 per frame under normal conditions. Non-sequential patterns, large gaps, or abnormally high values (>3500) strongly indicate frame injection using tools like aireplay-ng or replay attacks reusing captured frames.',
                'indicators': ['wlan.seq']
            },
            'impersonation_mac': {
                'description': 'MAC address impersonation indicators',
                'detail': 'Conflicting or duplicate MAC addresses detected across BSSID, source address (SA), transmitter address (TA), and receiver address (RA) fields. In legitimate WiFi traffic, these addresses follow strict 802.11 patterns: BSSID identifies the AP, SA is the original sender, TA is the transmitting radio, DA is destination, and RA is receiver. Mismatches indicate MAC spoofing where attackers clone legitimate device addresses to impersonate trusted devices, create fake access points (Evil Twin attacks), or perform man-in-the-middle attacks. Multiple devices claiming the same MAC address, MAC addresses appearing on different channels simultaneously, or inconsistent address relationships (e.g., BSSID ≠ AP MAC in infrastructure mode) are strong indicators of impersonation attacks used in Evil Twin APs with cloned BSSIDs, MAC spoofing for session hijacking, or Karma attacks with promiscuous BSSID responses.',
                'indicators': ['wlan.sa', 'wlan.bssid', 'wlan.ta']
            },
            'deauth_flood': {
                'description': 'Deauthentication/Disassociation flooding',
                'detail': 'High volume of deauthentication or disassociation management frames targeting clients or access points. These frames normally occur during graceful disconnections (reason codes 1-3) but become malicious when flooded. Attackers exploit the fact that 802.11 deauth/disassoc frames are unauthenticated in WPA2 and can be spoofed. Flooding these frames forces legitimate clients to disconnect, enabling denial of service attacks, credential capture during reconnection (WPA handshake capture), or forcing clients to connect to rogue APs. Reason codes 6-7 (class 2/3 frame from unauthenticated station) are particularly suspicious when repeated. Deauth (subtype 12) and disassoc (subtype 10) frames should be infrequent in normal operation; multiple deauth frames per second clearly indicate attack patterns used for WPA handshake capture, WiFi DoS, or Evil Twin attack preparation.',
                'indicators': ['wlan_mgt.fixed.reason_code', 'wlan.fc.type_subtype']
            },
            'beacon_flood': {
                'description': 'Beacon frame flooding',
                'detail': 'Excessive beacon frames indicate fake access point creation or network saturation attacks. Legitimate APs broadcast beacons at fixed intervals (typically 100ms or 102.4ms in TU units). Beacon flooding attacks create hundreds or thousands of fake SSIDs to overwhelm WiFi analyzers, confuse users, exhaust client scanning resources, or mask rogue APs among noise. Beacons transmitted faster than normal intervals (time_delta < 0.05s) or with identical timestamps suggest automated beacon injection. The Beacon Interval field should remain consistent for legitimate APs; rapid beacon transmission violates normal operation. This technique is used in SSID cloaking attacks, AP confusion attacks with duplicate SSIDs, and beacon flood DoS using tools like MDK3 or airbase-ng to hide rogue APs in a swarm of fake access points.',
                'indicators': ['wlan_mgt.fixed.beacon', 'wlan.fc.subtype']
            },
            'auth_flood': {
                'description': 'Authentication request flooding',
                'detail': 'Abnormal volume of authentication requests suggests brute force attempts, denial of service attacks, or AP resource exhaustion. WiFi authentication normally follows a structured handshake: Open System (algorithm 0) or Shared Key (algorithm 1). Flooding authentication frames overwhelms AP processing, exhausts connection tables, or attempts to discover valid clients for MAC spoofing. Rapid authentication attempts with different source MACs indicate automated attack tools. The authentication sequence field should alternate between 1 (request) and 2 (response) in normal operation. When combined with authentication failure responses or rapid retries, this indicates WEP/WPA key guessing attempts or exploits targeting authentication protocol vulnerabilities. Normal authentication occurs once per connection establishment; hundreds of auth frames per second clearly indicate authentication flood DoS, brute force attacks on WEP shared keys, or client authentication probing for network reconnaissance.',
                'indicators': ['wlan_mgt.fixed.auth.alg', 'wlan_mgt.fixed.auth_seq']
            },
            'probe_flood': {
                'description': 'Probe request/response flooding',
                'detail': 'Excessive probe requests or responses indicate network reconnaissance, AP impersonation, client tracking, or Karma attacks. Legitimate clients send probe requests when searching for known networks (directed probes with specific SSID) or discovering available networks (broadcast probes with null SSID). Abnormally high probe rates (>10/second or time_delta < 0.01s between frames) suggest automated scanning tools, wardriving activity, or rogue APs responding promiscuously to all probe requests. Normal client probing is periodic (every 60-120 seconds); rapid probing indicates active scanning or attack. Probe flooding can overwhelm APs with processing requests (DoS), enable client tracking by correlating probe patterns with MAC addresses, or facilitate Karma attacks where rogue APs impersonate any network by responding to all probes. The SSID field in probe requests also reveals client network history, enabling targeted attacks.',
                'indicators': ['wlan.fc.type', 'wlan.fc.subtype']
            },
            'malformed_frame': {
                'description': 'Malformed frame structure',
                'detail': 'Frame structure anomalies detected through corrupted FCS (Frame Check Sequence), invalid header fields, or 802.11 protocol violations. The FCS is a 32-bit CRC protecting frame integrity; bad FCS indicates transmission errors or deliberate frame corruption. While occasional bad FCS occurs naturally from RF interference (normal rate <1%), persistent patterns (>5% bad FCS rate) suggest crafted attack frames designed to exploit parsing vulnerabilities in WiFi drivers, trigger buffer overflows, or bypass security checks. Attackers may intentionally corrupt frames to test IDS evasion, exploit implementation flaws in WiFi chipsets (e.g., Broadpwn vulnerability), or cause packet processing errors. The radiotap "bad FCS" flag indicates verification failure; legitimate environmental interference should be random, not systematic. Consistent malformed frames suggest frame fuzzing attacks or attempts to exploit WiFi stack vulnerabilities.',
                'indicators': ['radiotap.flags.badfcs', 'wlan.fcs_good']
            },
            'encryption_downgrade': {
                'description': 'Encryption downgrade attempt',
                'detail': 'Security parameters suggest attempts to force weaker encryption or disable protection mechanisms. Legitimate WiFi networks advertise encryption capabilities (WPA2/WPA3) in beacon capability fields and RSN Information Elements. Downgrade attacks manipulate these advertisements to force clients into using weaker protocols (WPA2→WPA→Open) or disable management frame protection (MFP). The Privacy capability bit (bit 4) claims encryption support, but if subsequent data frames lack the Protected Frame flag (bit 14 in Frame Control), this indicates either severe misconfiguration or active downgrade attack. Normal secure networks maintain consistency: Privacy=1, RSN element present, and Protected flag set on encrypted frames. Mismatches enable attackers to capture unencrypted credentials, bypass WPA3 security enhancements (Dragonblood attacks), or perform Evil Twin attacks offering weaker security. This pattern is critical in KRACK attacks and WPA3 transition mode exploitation.',
                'indicators': ['wlan_mgt.fixed.capabilities.privacy', 'wlan_mgt.rsn.version']
            },
            'power_save_abuse': {
                'description': 'Power save mechanism abuse',
                'detail': 'Abnormal power management flag usage exploits WiFi power-saving protocols to drain device batteries or cause denial of service. WiFi power management allows clients to enter sleep mode (PM bit = 1), with APs buffering frames and using TIM (Traffic Indication Map) to signal buffered data. The More Data bit indicates additional buffered frames awaiting delivery. Attackers can abuse this by constantly forcing wake-ups through fake TIM announcements (battery drain attack), sending frames with More Data bit set continuously to prevent sleep, or exploiting APSD (Automatic Power Save Delivery) mechanisms. Excessive power management transitions or persistent More Data flags without actual data delivery indicate power save abuse. This attack is particularly effective against IoT devices and mobile clients, causing rapid battery depletion and potential DoS through resource exhaustion.',
                'indicators': ['wlan.fc.pwrmgt', 'wlan_mgt.fixed.capabilities.apsd']
            },
            'qos_manipulation': {
                'description': 'QoS priority manipulation',
                'detail': 'Suspicious QoS (Quality of Service) parameters suggest priority hijacking or traffic manipulation. The 802.11e QoS extension uses TID (Traffic Identifier, 0-7) and priority fields to manage traffic classes: 0-1 for background, 2-3 for best effort, 4-5 for video, 6-7 for voice and network control. Priority 7 is reserved for critical network control traffic and should rarely appear in normal client data. Attackers can manipulate QoS fields to gain unfair bandwidth advantage, bypass traffic shaping policies, or inject high-priority malicious frames that preempt legitimate traffic. Abnormally high priority values (6-7) in regular data frames, inconsistent TID assignments, or QoS manipulation combined with other attack indicators suggest deliberate protocol abuse. This enables attackers to prioritize attack traffic, cause QoS-based DoS by exhausting high-priority queues, or evade QoS-aware security monitoring.',
                'indicators': ['wlan.qos.priority', 'wlan.qos.tid']
            }
        }
    
    def initialize_explainer(self, sample_data):
        """
        Initialize SHAP explainer with sample data
        Args:
            sample_data: DataFrame of sample features for background
        """
        print("🔍 Initializing SHAP explainer...")
        
        try:
            # Extract the actual Random Forest model from pipeline
            if hasattr(self.model, 'named_steps'):
                # It's a pipeline - extract the classifier
                print("📦 Detected Pipeline, extracting Random Forest classifier...")
                
                # Common names for the model step in pipelines
                possible_names = ['classifier', 'model', 'randomforest', 'rf', 'estimator', 'random_forest_model']
                
                rf_model = None
                for name in possible_names:
                    if name in self.model.named_steps:
                        rf_model = self.model.named_steps[name]
                        print(f" Found model at pipeline step: '{name}'")
                        break
                
                if rf_model is None:
                    # Try to get the last step
                    steps = list(self.model.named_steps.keys())
                    if steps:
                        rf_model = self.model.named_steps[steps[-1]]
                        print(f" Using last pipeline step: '{steps[-1]}'")
                
                if rf_model is None:
                    raise ValueError("Could not extract model from pipeline")
                    
            else:
                # Direct model (not a pipeline)
                print(" Direct Random Forest model detected")
                rf_model = self.model
            
            # Verify it's a tree-based model
            if not hasattr(rf_model, 'estimators_'):
                raise ValueError(f"Model type {type(rf_model)} is not a tree-based model")
            
            print(f"🌲 Model type: {type(rf_model).__name__}")
            print(f"🌲 Number of trees: {len(rf_model.estimators_)}")
            
            # Create explainer with a sample of background data
            background = shap.sample(sample_data, min(200, len(sample_data)))
            self.explainer = shap.TreeExplainer(rf_model, background)
            self.feature_names = sample_data.columns.tolist()
            
            print(" SHAP explainer initialized successfully")
            return True
            
        except Exception as e:
            print(f"⚠️ SHAP initialization failed: {e}")
            print("📝 Falling back to feature importance method")
            self.explainer = None
            self.feature_names = sample_data.columns.tolist() if hasattr(sample_data, 'columns') else None
            return False
    
    def explain_prediction(self, feature_values, feature_names=None, actual_prediction=None):
        """
        Explain a single prediction
        
        Args:
            feature_values: numpy array, pandas Series, or dict of feature values
            feature_names: list of feature names (optional)
            actual_prediction: boolean - True if threat, False if normal (optional but recommended)
        
        Returns:
            dict with explanation details
        """
        if self.explainer is None:
            return self._fallback_explanation(feature_values, feature_names, actual_prediction)
        
        try:
            # Convert to proper format for SHAP
            if isinstance(feature_values, dict):
                feature_names = list(feature_values.keys())
                feature_values = np.array(list(feature_values.values()), dtype=np.float64).reshape(1, -1)
            elif hasattr(feature_values, 'values'):  # pandas Series
                if feature_names is None:
                    feature_names = feature_values.index.tolist()
                feature_values = feature_values.values.astype(np.float64).reshape(1, -1)
            elif isinstance(feature_values, np.ndarray):
                # Ensure it's float64 and 2D
                feature_values = feature_values.astype(np.float64)
                if len(feature_values.shape) == 1:
                    feature_values = feature_values.reshape(1, -1)
            else:
                # Try to convert to numpy array
                feature_values = np.array(feature_values, dtype=np.float64).reshape(1, -1)
            
            # Validate shape
            if feature_values.shape[0] != 1:
                raise ValueError(f"Expected 1 sample, got {feature_values.shape[0]}")
            
            n_features = feature_values.shape[1]
            print(f"🔍 Generating SHAP explanation for {n_features} features...")
            
            # Get SHAP values
            shap_values = self.explainer.shap_values(feature_values)
            
            print(f"📊 Raw SHAP values shape: {shap_values.shape if hasattr(shap_values, 'shape') else type(shap_values)}")
            
            # Handle different SHAP output formats
            if isinstance(shap_values, list):
                # Multi-class: list of arrays, one per class
                print(f"📊 Multi-class output detected: {len(shap_values)} classes")
                
                # For threat detection, use the last class (typically the "threat" class)
                # Or sum all attack classes if there are multiple attack types
                if len(shap_values) == 2:
                    # Binary: [normal, threat]
                    shap_values_single = shap_values[1][0]  # Get threat class, first sample
                elif len(shap_values) == 4:
                    # AWID-2 multi-class: [normal, injection, flooding, impersonation]
                    # Sum all attack classes (indices 1, 2, 3)
                    shap_values_single = np.sum([shap_values[i][0] for i in range(1, 4)], axis=0)
                    print(f"📊 Summed SHAP values for all attack classes")
                else:
                    # Use last class as "threat"
                    shap_values_single = shap_values[-1][0]
                    
            elif len(shap_values.shape) == 3:
                # Shape: (n_samples, n_features, n_classes)
                print(f"📊 3D SHAP array detected: {shap_values.shape}")
                
                if shap_values.shape[2] == 2:
                    # Binary: use class 1 (threat)
                    shap_values_single = shap_values[0, :, 1]
                elif shap_values.shape[2] == 4:
                    # Multi-class: sum attack classes (indices 1, 2, 3)
                    shap_values_single = np.sum(shap_values[0, :, 1:], axis=1)
                    print(f"📊 Summed SHAP values across attack classes")
                else:
                    # Use last class
                    shap_values_single = shap_values[0, :, -1]
                    
            elif len(shap_values.shape) == 2:
                # Shape: (n_features, n_classes) - already extracted first sample
                print(f"📊 2D SHAP array detected: {shap_values.shape}")
                
                if shap_values.shape[1] == 2:
                    # Binary: use class 1
                    shap_values_single = shap_values[:, 1]
                elif shap_values.shape[1] == 4:
                    # Multi-class: sum attack classes
                    shap_values_single = np.sum(shap_values[:, 1:], axis=1)
                    print(f"📊 Summed SHAP values across attack classes")
                else:
                    # Use last class
                    shap_values_single = shap_values[:, -1]
                    
            else:
                # Shape: (n_features,) - already single dimension
                print(f"📊 1D SHAP array detected: {shap_values.shape}")
                shap_values_single = shap_values
            
            # Verify shape matches features
            if shap_values_single.shape[0] != n_features:
                raise ValueError(f"SHAP values shape {shap_values_single.shape[0]} doesn't match features {n_features}")
            
            # Get base value
            base_value = self.explainer.expected_value
            if isinstance(base_value, (list, np.ndarray)):
                if len(base_value) == 2:
                    base_value = base_value[1]  # Threat class
                elif len(base_value) == 4:
                    # Average of attack classes
                    base_value = np.mean(base_value[1:])
                else:
                    base_value = base_value[-1]  # Last class
            
            print(f" SHAP values processed: shape={shap_values_single.shape}, base_value={base_value:.4f}")
            
            if actual_prediction is not None:
                # Use the actual prediction from the model
                is_threat = actual_prediction
                print(f"🎯 Using actual prediction: is_threat={is_threat}")
            else:
                # Fallback: infer from SHAP values
                # Calculate sum of positive vs negative SHAP values
                total_positive = np.sum(shap_values_single[shap_values_single > 0])
                total_negative = np.sum(np.abs(shap_values_single[shap_values_single < 0]))
                is_threat = total_positive > total_negative
                print(f"📊 Inferred from SHAP values: is_threat={is_threat}")
            
            # Create explanation
            explanation = self._create_explanation(
                shap_values_single, 
                feature_values[0],  # Extract first (and only) row
                feature_names or self.feature_names,
                actual_prediction=is_threat
            )
            
            return explanation
            
        except Exception as e:
            print(f"⚠️ SHAP explanation failed: {e}")
            print(f"   Error type: {type(e).__name__}")
            import traceback
            traceback.print_exc()
            
            # Fallback to feature importance
            print("📝 Using fallback explanation method")
            return self._fallback_explanation(feature_values, feature_names, actual_prediction)
    
    def _create_explanation(self, shap_values, feature_values, feature_names, actual_prediction=None):
        """Create human-readable explanation from SHAP values"""
        try:
            # Ensure arrays are 1D and same length
            shap_values = np.array(shap_values).flatten()
            feature_values = np.array(feature_values).flatten()
            
            # Ensure lengths match
            min_len = min(len(shap_values), len(feature_values))
            if len(shap_values) != len(feature_values):
                print(f"⚠️ Trimming arrays to length {min_len}")
                shap_values = shap_values[:min_len]
                feature_values = feature_values[:min_len]
            
            if feature_names:
                if len(feature_names) > min_len:
                    feature_names = feature_names[:min_len]
                elif len(feature_names) < min_len:
                    # Pad with generic names
                    feature_names = feature_names + [f"Feature_{i}" for i in range(len(feature_names), min_len)]
            else:
                feature_names = [f"Feature_{i}" for i in range(min_len)]
            
            print(f"📊 Processing {len(shap_values)} SHAP values...")
            
            if actual_prediction is not None:
                # Use the actual prediction from the model
                is_threat = actual_prediction
                print(f"🎯 Using actual prediction: is_threat={is_threat}")
            else:
                # Fallback: use SHAP values to infer threat
                total_positive = np.sum(shap_values[shap_values > 0])
                total_negative = np.sum(np.abs(shap_values[shap_values < 0]))
                is_threat = total_positive > total_negative
                print(f"📊 Inferred from SHAP: is_threat={is_threat} (pos={total_positive:.3f}, neg={total_negative:.3f})")
            
            # Get top contributing features (by absolute SHAP value)
            abs_shap = np.abs(shap_values)
            
            # Filter out NaN and inf values
            valid_indices = np.isfinite(abs_shap) & np.isfinite(feature_values)
            if not np.any(valid_indices):
                raise ValueError("No valid (non-NaN, non-inf) features found")
            
            # Get indices of valid values, sorted by absolute SHAP value
            valid_abs_shap = abs_shap[valid_indices]
            valid_feature_indices = np.where(valid_indices)[0]
            sorted_indices = np.argsort(valid_abs_shap)[::-1]
            
            top_features = []
            for i in sorted_indices[:5]:  # Top 5
                try:
                    idx = valid_feature_indices[i]
                    feature_name = feature_names[idx]
                    shap_value = float(shap_values[idx])
                    feature_value = float(feature_values[idx])
                    
                    # Determine contribution direction
                    contribution = "increases" if shap_value > 0 else "decreases"
                    impact = abs(shap_value)
                    
                    # Get human-readable name
                    readable_name = self.feature_descriptions.get(
                        feature_name, 
                        feature_name.replace('_', ' ').replace('.', ' ').title()
                    )
                    
                    # Format value nicely
                    if abs(feature_value) < 0.01:
                        value_str = f"{feature_value:.4f}"
                    elif abs(feature_value) < 1:
                        value_str = f"{feature_value:.2f}"
                    else:
                        value_str = f"{feature_value:.1f}"
                    
                    top_features.append({
                        'feature': feature_name,
                        'readable_name': readable_name,
                        'value': feature_value,
                        'shap_value': shap_value,
                        'contribution': contribution,
                        'impact': impact,
                        'explanation': f"{readable_name} (value: {value_str}) {contribution} threat score by {impact:.3f}"
                    })
                except Exception as e:
                    print(f"⚠️ Error processing feature at index {i}: {e}")
                    continue
            
            if not top_features:
                raise ValueError("No valid features could be processed")
            
            print(f" Processed {len(top_features)} top features")
            
            patterns = self._detect_patterns(feature_values, feature_names, is_threat=is_threat)
            
            # Generate summary
            summary = self._generate_summary(top_features, patterns, is_threat)
            
            return {
                'top_features': top_features,
                'patterns_detected': patterns,
                'summary': summary,
                'is_threat': is_threat,
                'confidence_factors': {
                    'threat_indicators': float(sum([f['shap_value'] for f in top_features if f['shap_value'] > 0])),
                    'normal_indicators': float(abs(sum([f['shap_value'] for f in top_features if f['shap_value'] < 0])))
                },
                'method': 'shap'
            }
            
        except Exception as e:
            print(f"⚠️ Error creating explanation: {e}")
            import traceback
            traceback.print_exc()
            
            # Return minimal explanation
            return {
                'top_features': [],
                'patterns_detected': [],
                'summary': 'Classification completed. Unable to generate detailed explanation.',
                'method': 'error_fallback',
                'error': str(e)
            }
    
    def _detect_patterns(self, feature_values, feature_names, is_threat=False):
        """
        Detect WiFi-specific attack patterns in feature values
        
        Args:
            feature_values: Array of feature values
            feature_names: List of feature names
            is_threat: Boolean indicating if this is classified as a threat
        
        Returns:
            List of detected patterns (empty if not a threat)
        """
        patterns = []
        
        if not is_threat:
            return patterns
        
        # Create feature dict for easy access
        features = dict(zip(feature_names, feature_values))
        
        # Pattern 1: Excessive fragmentation
        frag_val = features.get('wlan.frag', 0)
        if frag_val > 5:
            severity = 'critical' if frag_val > 10 else 'high' if frag_val > 7 else 'medium'
            patterns.append({
                'pattern': 'excessive_fragmentation',
                'description': self.attack_patterns['excessive_fragmentation']['description'],
                'detail': self.attack_patterns['excessive_fragmentation']['detail'],
                'severity': severity,
                'value': f'Fragment count: {frag_val}'
            })
        
        # Pattern 2: Abnormal signal strength
        signal = features.get('radiotap.dbm_antsignal', 0)
        if signal != 0 and (signal < -85 or signal > -10):
            severity = 'high' if signal < -90 or signal > -5 else 'medium'
            patterns.append({
                'pattern': 'abnormal_signal',
                'description': self.attack_patterns['abnormal_signal']['description'],
                'detail': self.attack_patterns['abnormal_signal']['detail'],
                'severity': severity,
                'value': f'Signal: {signal} dBm'
            })
        
        # Pattern 3: Rapid sequence changes (potential injection)
        seq = features.get('wlan.seq', 0)
        if seq > 3500:  # Abnormally high sequence
            patterns.append({
                'pattern': 'rapid_sequence',
                'description': self.attack_patterns['rapid_sequence']['description'],
                'detail': self.attack_patterns['rapid_sequence']['detail'],
                'severity': 'high',
                'value': f'Sequence number: {int(seq)}'
            })
        
        # Pattern 4: Deauth/Disassoc indicators (only flag if multiple indicators)
        reason_code = features.get('wlan_mgt.fixed.reason_code', 0)
        frame_subtype = features.get('wlan.fc.subtype', 0)
        if reason_code > 0 and frame_subtype in [10, 11, 12]:  # Both must be present
            patterns.append({
                'pattern': 'deauth_flood',
                'description': self.attack_patterns['deauth_flood']['description'],
                'detail': self.attack_patterns['deauth_flood']['detail'],
                'severity': 'critical',
                'value': f'Reason code: {int(reason_code)}'
            })
        
        # Pattern 5: Only detect beacon/probe flooding if there's actual flooding behavior
        frame_type = features.get('wlan.fc.type', 0)
        time_delta = features.get('frame.time_delta', 0)
        
        # Beacon flooding: very short time between beacons (normal is ~100ms)
        if frame_type == 0 and frame_subtype == 8 and time_delta < 0.05:
            patterns.append({
                'pattern': 'beacon_flood',
                'description': self.attack_patterns['beacon_flood']['description'],
                'detail': self.attack_patterns['beacon_flood']['detail'],
                'severity': 'medium',
                'value': f'Beacon interval: {time_delta:.3f}s (abnormally fast)'
            })
        
        # Probe flooding: rapid probe requests
        if frame_type == 0 and frame_subtype in [4, 5] and time_delta < 0.01:
            patterns.append({
                'pattern': 'probe_flood',
                'description': self.attack_patterns['probe_flood']['description'],
                'detail': self.attack_patterns['probe_flood']['detail'],
                'severity': 'medium',
                'value': f'Probe rate: {time_delta:.4f}s between frames'
            })
        
        # Pattern 6: Bad FCS (malformed frames)
        bad_fcs = features.get('radiotap.flags.badfcs', 0)
        if bad_fcs > 0:
            patterns.append({
                'pattern': 'malformed_frame',
                'description': self.attack_patterns['malformed_frame']['description'],
                'detail': self.attack_patterns['malformed_frame']['detail'],
                'severity': 'high',
                'value': 'Corrupted frame checksum'
            })
        
        # Pattern 7: Encryption/Privacy indicators - only flag if combined with other suspicious behavior
        privacy_cap = features.get('wlan_mgt.fixed.capabilities.privacy', 0)
        rsn_version = features.get('wlan_mgt.rsn.version', 0)
        protected_flag = features.get('wlan.fc.protected', 0)
        
        # Only flag if claiming encryption but not using it
        if privacy_cap > 0 and protected_flag == 0 and len(patterns) > 0:
            patterns.append({
                'pattern': 'encryption_downgrade',
                'description': self.attack_patterns['encryption_downgrade']['description'],
                'detail': self.attack_patterns['encryption_downgrade']['detail'],
                'severity': 'medium',
                'value': 'Encryption capability present but not used'
            })
        
        # Pattern 8: QoS manipulation - only if extremely high priority
        qos_priority = features.get('wlan.qos.priority', -1)
        if qos_priority == 7:  # Maximum priority (reserved for network control)
            patterns.append({
                'pattern': 'qos_manipulation',
                'description': self.attack_patterns['qos_manipulation']['description'],
                'detail': self.attack_patterns['qos_manipulation']['detail'],
                'severity': 'medium',
                'value': f'Reserved priority level: {int(qos_priority)}'
            })
        
        return patterns
    
    def _generate_summary(self, top_features, patterns, is_threat):
        """Generate human-readable summary with attack context"""
        
        if is_threat:
            summary = "⚠️ **Threat Detected** - "
            
            if patterns:
                # Lead with most critical pattern
                critical_patterns = [p for p in patterns if p.get('severity') == 'critical']
                high_patterns = [p for p in patterns if p.get('severity') == 'high']
                
                if critical_patterns:
                    main_pattern = critical_patterns[0]
                    summary += f"{main_pattern['description']}. {main_pattern['detail']}. "
                elif high_patterns:
                    main_pattern = high_patterns[0]
                    summary += f"{main_pattern['description']}. {main_pattern['detail']}. "
                else:
                    summary += f"{patterns[0]['description']}. "
            
            if top_features:
                threat_features = [f for f in top_features if f['shap_value'] > 0]
                if threat_features:
                    main_feature = threat_features[0]['readable_name']
                    summary += f"Primary indicator: {main_feature}. "
            
        else:
            summary = " **Normal Traffic** - "
            summary += "All WiFi frame parameters within expected ranges. "
            summary += "No malicious patterns detected in frame structure, timing, or addressing."
        
        return summary
    
    def _fallback_explanation(self, feature_values, feature_names, actual_prediction=None):
        """Enhanced fallback explanation using feature importance"""
        
        # Use simple feature importance from Random Forest
        if hasattr(self.model, 'feature_importance_'):
            importances = self.model.feature_importance_
        elif hasattr(self.model, 'named_steps'):
            importances = self.model.named_steps['classifier'].feature_importance_
        else:
            return {'error': 'Unable to generate explanation'}
        
        # Get top features by importance
        indices = np.argsort(importances)[::-1][:5]
        
        top_features = []
        for idx in indices:
            if feature_names:
                feature_name = feature_names[idx]
                feature_value = feature_values[idx] if hasattr(feature_values, '__getitem__') else 0
            else:
                feature_name = f"Feature_{idx}"
                feature_value = 0
            
            top_features.append({
                'feature': feature_name,
                'readable_name': self.feature_descriptions.get(feature_name, feature_name),
                'importance': float(importances[idx]),
                'value': float(feature_value)
            })
        
        return {
            'top_features': top_features,
            'summary': 'Classification based on learned patterns from training data',
            'method': 'feature_importance'
        }
    
    def get_global_feature_importance(self):
        """Get overall feature importance from the model"""
        
        if hasattr(self.model, 'feature_importances_'):
            importances = self.model.feature_importances_
        elif hasattr(self.model, 'named_steps'):
            importances = self.model.named_steps['classifier'].feature_importances_
        else:
            return []
        
        if self.feature_names is None:
            return list(enumerate(importances))
        
        feature_importance = [
            {
                'feature': name,
                'readable_name': self.feature_descriptions.get(name, name),
                'importance': float(imp)
            }
            for name, imp in zip(self.feature_names, importances)
        ]
        
        # Sort by importance
        feature_importance.sort(key=lambda x: x['importance'], reverse=True)
        
        return feature_importance[:20]  # Top 20