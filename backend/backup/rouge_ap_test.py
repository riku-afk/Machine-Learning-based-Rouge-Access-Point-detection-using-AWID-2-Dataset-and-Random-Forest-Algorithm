"""
Rogue AP Detection Testing Pipeline
Tests trained model with real network captures from Wireshark/tcpdump

Usage:
1. Capture WiFi traffic: sudo wireshark -i wlan0 -w capture.pcap
2. Convert PCAP: python test_rogue_ap.py convert capture.pcap
3. Test model: python test_rogue_ap.py test capture_features.csv
4. Live monitor: python test_rogue_ap.py live wlan0
"""

import os
import sys
import json
import joblib
import pandas as pd
import numpy as np
import subprocess
import argparse
from pathlib import Path
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

# --- Paths ---
BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "data" / "models" / "awid3_rf_balanced_model.pkl"
IMPUTER_PATH = BASE_DIR / "data" / "models" / "awid3_imputer.pkl"
ENCODERS_PATH = BASE_DIR / "data" / "models" / "awid3_label_encoders.pkl"
FEATURE_NAMES_PATH = BASE_DIR / "data" / "models" / "awid3_feature_names.json"
TEST_OUTPUT_PATH = BASE_DIR / "data" / "test_results"
TEST_OUTPUT_PATH.mkdir(parents=True, exist_ok=True)

class PcapToAwid3Converter:
    """Convert PCAP files to AWID3-compatible feature format"""
    
    def __init__(self):
        self.awid3_fields = [
            # Frame level
            'frame.encap_type', 'frame.len', 'frame.number', 
            'frame.time_delta', 'frame.time_relative',
            
            # Radiotap
            'radiotap.channel.freq', 'radiotap.datarate',
            'radiotap.dbm_antsignal', 'radiotap.length',
            
            # WLAN fields (critical for rogue AP detection)
            'wlan.sa',  # Source Address
            'wlan.da',  # Destination Address  
            'wlan.ta',  # Transmitter Address
            'wlan.bssid',  # BSSID
            'wlan.ssid',  # SSID
            'wlan.fc.type', 'wlan.fc.subtype',
            'wlan.fc.protected',  # Encryption
            'wlan.fc.pwrmgt', 'wlan.fc.retry',
            'wlan.seq', 'wlan.duration',
            
            # Radio information
            'wlan_radio.channel',
            'wlan_radio.frequency', 
            'wlan_radio.signal_dbm',
            'wlan_radio.data_rate',
            
            # Security
            'wlan.rsn.capabilities.mfpc',
            'wlan.fixed.capabilities.ess',
            
            # Optional higher layer
            'arp.src.hw_mac', 'arp.dst.hw_mac'
        ]
    
    def pcap_to_csv(self, pcap_file, output_csv=None):
        """Convert PCAP to CSV using tshark"""
        
        if output_csv is None:
            output_csv = Path(pcap_file).stem + "_features.csv"
        
        print(f"Converting {pcap_file} to AWID3 format...")
        
        # Build tshark command
        fields_arg = " -e ".join(self.awid3_fields)
        cmd = f'tshark -r {pcap_file} -T fields -E header=y -E separator=, -e {fields_arg}'
        
        try:
            # Run tshark
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
            
            if result.returncode != 0:
                print(f"Error running tshark: {result.stderr}")
                return None
            
            # Save output to CSV
            with open(output_csv, 'w') as f:
                f.write(result.stdout)
            
            print(f"Saved features to {output_csv}")
            
            # Post-process CSV
            df = pd.read_csv(output_csv)
            df = self._clean_features(df)
            df.to_csv(output_csv, index=False)
            
            return output_csv
            
        except Exception as e:
            print(f"Error converting PCAP: {e}")
            return None
    
    def _clean_features(self, df):
        """Clean and prepare features to match AWID3 training format"""
        
        # Replace empty values with appropriate defaults
        df = df.replace('', np.nan)
        
        # Handle MAC addresses
        mac_cols = ['wlan.sa', 'wlan.da', 'wlan.ta', 'wlan.bssid', 
                    'arp.src.hw_mac', 'arp.dst.hw_mac']
        for col in mac_cols:
            if col in df.columns:
                df[col] = df[col].fillna('00:00:00:00:00:00')
        
        # Handle SSID
        if 'wlan.ssid' in df.columns:
            df['wlan.ssid'] = df['wlan.ssid'].fillna('HIDDEN')
        
        # Convert numeric fields
        numeric_cols = ['frame.len', 'frame.number', 'wlan.seq', 
                       'wlan_radio.channel', 'radiotap.dbm_antsignal',
                       'wlan.fc.protected', 'wlan.fc.type', 'wlan.fc.subtype']
        
        for col in numeric_cols:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors='coerce').fillna(0)
        
        return df

class RogueAPTester:
    """Test rogue AP detection model on network captures"""
    
    def __init__(self):
        self.model = None
        self.imputer = None
        self.encoders = None
        self.feature_names = None
        self.load_model()
    
    def load_model(self):
        """Load trained model and preprocessing artifacts"""
        
        print("Loading model and artifacts...")
        
        try:
            self.model = joblib.load(MODEL_PATH)
            self.imputer = joblib.load(IMPUTER_PATH)
            self.encoders = joblib.load(ENCODERS_PATH)
            
            with open(FEATURE_NAMES_PATH, 'r') as f:
                self.feature_names = json.load(f)
            
            print(f"Model loaded successfully!")
            print(f"Expected features: {len(self.feature_names)}")
            
        except Exception as e:
            print(f"Error loading model: {e}")
            sys.exit(1)
    
    def preprocess_features(self, df):
        """Preprocess features to match training format"""
        
        print(f"Preprocessing {len(df)} samples...")
        
        # Extract MAC OUI features
        for mac_col in ['wlan.sa', 'wlan.da', 'wlan.ta', 'wlan.bssid']:
            if mac_col in df.columns:
                df[f'{mac_col}_oui'] = self._extract_oui(df[mac_col])
                df = df.drop(columns=[mac_col])
        
        # SSID features
        if 'wlan.ssid' in df.columns:
            df['ssid_length'] = df['wlan.ssid'].astype(str).str.len()
            df['ssid_is_hidden'] = (df['wlan.ssid'] == 'HIDDEN').astype(int)
            df['ssid_has_special'] = df['wlan.ssid'].astype(str).str.contains(r'[^a-zA-Z0-9\-_]', regex=True).astype(int)
        
        # Channel features
        if 'wlan_radio.channel' in df.columns:
            df['channel_2ghz'] = df['wlan_radio.channel'].apply(lambda x: 1 if x in range(1, 15) else 0)
            df['channel_5ghz'] = df['wlan_radio.channel'].apply(lambda x: 1 if x in range(36, 166) else 0)
        
        # Encode categorical columns using saved encoders
        for col, encoder in self.encoders.items():
            if col in df.columns:
                df[col] = df[col].fillna('MISSING')
                try:
                    df[col] = encoder.transform(df[col].astype(str))
                except:
                    # Handle unseen categories
                    df[col] = 0
        
        # Align features with training set
        for feat in self.feature_names:
            if feat not in df.columns:
                df[feat] = 0  # Add missing features

        # Select and order features
        df = df[self.feature_names]

        # --- NEW: ensure ALL columns passed to imputer are numeric ---
        # Replace any leftover placeholder strings like '?' with NaN
        df = df.replace({'?': np.nan, '': np.nan, 'NA': np.nan, 'N/A': np.nan, 'None': np.nan})

        # Force numeric conversion for all columns. Non-convertible values will become NaN.
        # Keep track of columns that were object type before conversion for logging/debug
        obj_cols = df.select_dtypes(include=['object', 'category']).columns.tolist()
        if obj_cols:
            # Try to coerce objects to numeric; if not convertible they become NaN
            for c in obj_cols:
                try:
                    df[c] = pd.to_numeric(df[c], errors='coerce')
                except Exception:
                    # as a fallback, fill with 0 (or leave NaN to be handled by imputer)
                    df[c] = np.nan

        # At this point, df should be all numeric; if not, coerce whole frame
        df = df.apply(pd.to_numeric, errors='coerce')

        # Optionally: log how many NaNs per column (helpful while debugging)
        # print('Missing values per feature after coercion:')
        # print(df.isna().sum())

        # Impute missing values (imputer expects numeric array)
        df_imputed = self.imputer.transform(df)

        return pd.DataFrame(df_imputed, columns=self.feature_names)
    
    def _extract_oui(self, mac_series):
        """Extract OUI from MAC address"""
        def get_oui(mac):
            try:
                if pd.isna(mac) or mac == '00:00:00:00:00:00':
                    return 'unknown'
                mac_str = str(mac).upper().replace(':', '').replace('-', '')
                if len(mac_str) >= 6:
                    return mac_str[:6]
                return 'invalid'
            except:
                return 'unknown'
        return mac_series.apply(get_oui)
    
    def test_capture(self, csv_file):
        """Test model on converted capture file"""
        
        print(f"\n{'='*60}")
        print(f"Testing capture: {csv_file}")
        print(f"{'='*60}")
        
        # Load data
        df = pd.read_csv(csv_file, na_values=['', ' ', 'NA', 'N/A', 'na', '?', 'None'])
        print(f"Loaded {len(df)} packets")
        
        # Group by access point (BSSID/SSID combination)
        if 'wlan.bssid' in df.columns and 'wlan.ssid' in df.columns:
            ap_groups = df.groupby(['wlan.bssid', 'wlan.ssid']).agg({
                'frame.len': 'mean',
                'wlan.seq': 'count',  # Number of packets
                'wlan.fc.retry': 'mean',
                'radiotap.dbm_antsignal': 'mean'
            }).reset_index()
            
            print(f"\nFound {len(ap_groups)} unique access points")
        else:
            ap_groups = df
        
        # Preprocess
        X = self.preprocess_features(df)
        
        # Predict
        predictions = self.model.predict(X)
        probabilities = self.model.predict_proba(X)
        
        # Aggregate results by access point
        results = self._aggregate_results(df, predictions, probabilities)
        
        # Display results
        self._display_results(results)
        
        # Save detailed report
        self._save_report(results, csv_file)
        
        return results
    
    def _aggregate_results(self, df, predictions, probabilities):
        """Aggregate predictions by access point"""
        
        results = []
        
        # If we have BSSID/SSID, group by them
        if 'wlan.bssid' in df.columns and 'wlan.ssid' in df.columns:
            df['prediction'] = predictions
            df['rogue_prob'] = probabilities[:, 1]
            
            ap_summary = df.groupby(['wlan.bssid', 'wlan.ssid']).agg({
                'prediction': lambda x: x.mode()[0] if len(x.mode()) > 0 else 0,
                'rogue_prob': 'mean',
                'frame.len': 'mean',
                'wlan.seq': 'count'
            }).reset_index()
            
            for _, ap in ap_summary.iterrows():
                results.append({
                    'bssid': ap['wlan.bssid'],
                    'ssid': ap['wlan.ssid'],
                    'classification': 'ROGUE AP' if ap['prediction'] == 1 else 'NORMAL',
                    'rogue_probability': ap['rogue_prob'],
                    'packet_count': ap['wlan.seq'],
                    'avg_frame_size': ap['frame.len']
                })
        else:
            # No grouping, per-packet results
            for i in range(len(predictions)):
                results.append({
                    'packet_index': i,
                    'classification': 'ROGUE AP' if predictions[i] == 1 else 'NORMAL',
                    'rogue_probability': probabilities[i, 1]
                })
        
        return results
    
    def _display_results(self, results):
        """Display test results"""
        
        print("\n" + "="*60)
        print("DETECTION RESULTS")
        print("="*60)
        
        if 'bssid' in results[0]:
            # AP-level results
            print(f"\n{'BSSID':<20} {'SSID':<20} {'Status':<15} {'Risk Score':<12} {'Packets'}")
            print("-"*80)
            
            # Sort by risk score
            sorted_results = sorted(results, key=lambda x: x['rogue_probability'], reverse=True)
            
            for r in sorted_results[:20]:  # Show top 20
                status_color = '\033[91m' if r['classification'] == 'ROGUE AP' else '\033[92m'
                reset_color = '\033[0m'
                
                print(f"{r['bssid']:<20} {r['ssid']:<20} "
                      f"{status_color}{r['classification']:<15}{reset_color} "
                      f"{r['rogue_probability']:<12.3f} {r['packet_count']}")
            
            # Summary statistics
            rogue_count = sum(1 for r in results if r['classification'] == 'ROGUE AP')
            print(f"\n{'='*60}")
            print(f"SUMMARY:")
            print(f"  Total APs detected: {len(results)}")
            print(f"  🚨 Rogue APs: {rogue_count}")
            print(f"  ✅ Normal APs: {len(results) - rogue_count}")
            
            if rogue_count > 0:
                print(f"\n⚠️  WARNING: {rogue_count} POTENTIAL ROGUE ACCESS POINTS DETECTED!")
                print("  Recommended actions:")
                print("  1. Investigate high-risk APs immediately")
                print("  2. Check for unauthorized SSIDs")
                print("  3. Verify MAC addresses against known devices")
                print("  4. Monitor for unusual traffic patterns")
        
        else:
            # Packet-level results
            rogue_packets = sum(1 for r in results if r['classification'] == 'ROGUE AP')
            print(f"Total packets analyzed: {len(results)}")
            print(f"Rogue packets detected: {rogue_packets}")
            print(f"Normal packets: {len(results) - rogue_packets}")
    
    def _save_report(self, results, source_file):
        """Save detailed detection report"""
        
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        report_file = TEST_OUTPUT_PATH / f"detection_report_{timestamp}.json"
        
        report = {
            'timestamp': timestamp,
            'source_file': str(source_file),
            'model_used': str(MODEL_PATH),
            'total_analyzed': len(results),
            'detections': results,
            'summary': {
                'rogue_aps': sum(1 for r in results if r['classification'] == 'ROGUE AP'),
                'normal_aps': sum(1 for r in results if r['classification'] == 'NORMAL'),
                'high_risk': sum(1 for r in results if r.get('rogue_probability', 0) > 0.8)
            }
        }
        
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2)
        
        print(f"\nDetailed report saved to: {report_file}")

class LiveMonitor:
    """Live WiFi monitoring for rogue AP detection"""
    
    def __init__(self, interface='wlan0'):
        self.interface = interface
        self.converter = PcapToAwid3Converter()
        self.tester = RogueAPTester()
    
    def start_monitoring(self, duration=60):
        """Start live monitoring"""
        
        print(f"\n{'='*60}")
        print(f"LIVE ROGUE AP MONITORING")
        print(f"Interface: {self.interface}")
        print(f"Duration: {duration} seconds")
        print(f"{'='*60}\n")
        
        # Create temporary capture file
        temp_pcap = TEST_OUTPUT_PATH / f"live_capture_{datetime.now():%Y%m%d_%H%M%S}.pcap"
        
        try:
            # Start packet capture
            print(f"Starting packet capture on {self.interface}...")
            cmd = f"sudo timeout {duration} tcpdump -i {self.interface} -w {temp_pcap}"
            
            result = subprocess.run(cmd, shell=True, capture_output=True)
            
            if result.returncode != 0 and result.returncode != 124:  # 124 is timeout exit code
                print(f"Error capturing packets: {result.stderr.decode()}")
                return
            
            print(f"Capture complete. Analyzing...")
            
            # Convert to CSV
            csv_file = self.converter.pcap_to_csv(temp_pcap)
            
            if csv_file:
                # Test with model
                self.tester.test_capture(csv_file)
            
        except KeyboardInterrupt:
            print("\nMonitoring stopped by user")
        except Exception as e:
            print(f"Error during monitoring: {e}")

def main():
    parser = argparse.ArgumentParser(description='Test Rogue AP Detection Model')
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # Convert command
    convert_parser = subparsers.add_parser('convert', help='Convert PCAP to AWID3 format')
    convert_parser.add_argument('pcap', help='PCAP file to convert')
    convert_parser.add_argument('-o', '--output', help='Output CSV file')
    
    # Test command
    test_parser = subparsers.add_parser('test', help='Test model on capture')
    test_parser.add_argument('csv', help='CSV file with features')
    
    # Live monitoring
    live_parser = subparsers.add_parser('live', help='Live monitoring')
    live_parser.add_argument('interface', help='Network interface (e.g., wlan0)')
    live_parser.add_argument('-d', '--duration', type=int, default=60, help='Duration in seconds')
    
    # Setup test environment
    setup_parser = subparsers.add_parser('setup', help='Setup test AP for validation')
    
    args = parser.parse_args()
    
    if args.command == 'convert':
        converter = PcapToAwid3Converter()
        converter.pcap_to_csv(args.pcap, args.output)
    
    elif args.command == 'test':
        tester = RogueAPTester()
        tester.test_capture(args.csv)
    
    elif args.command == 'live':
        monitor = LiveMonitor(args.interface)
        monitor.start_monitoring(args.duration)
    
    elif args.command == 'setup':
        setup_test_environment()
    
    else:
        parser.print_help()

def setup_test_environment():
    """Setup instructions for creating test rogue AP"""
    
    print("""
    ========================================
    ROGUE AP TEST ENVIRONMENT SETUP
    ========================================
    
    To properly test the model, you can create a controlled rogue AP:
    
    1. CREATING A TEST ROGUE AP (Linux):
    -------------------------------------
    # Install hostapd
    sudo apt-get install hostapd dnsmasq
    
    # Create hostapd config (/tmp/hostapd.conf):
    interface=wlan1
    driver=nl80211
    ssid=TEST_ROGUE_AP
    hw_mode=g
    channel=6
    auth_algs=1
    wpa=0  # Open network (typical rogue AP)
    
    # Start rogue AP
    sudo hostapd /tmp/hostapd.conf
    
    2. CAPTURE TRAFFIC (Another machine):
    -------------------------------------
    # Put interface in monitor mode
    sudo airmon-ng start wlan0
    
    # Capture all WiFi traffic
    sudo airodump-ng -w capture --output-format pcap wlan0mon
    
    # Or use Wireshark with monitor mode
    sudo wireshark -i wlan0mon -k
    
    3. TESTING SCENARIOS:
    -------------------------------------
    A) Evil Twin Attack:
       - Create AP with same SSID as legitimate network
       - Use different MAC but same channel
    
    B) Karma Attack Simulation:
       - Create multiple SSIDs rapidly
       - Respond to all probe requests
    
    C) Deauth Attack:
       - Use aireplay-ng to send deauth frames
       - sudo aireplay-ng -0 10 -a [AP_MAC] wlan0mon
    
    4. VALIDATION CHECKLIST:
    -------------------------------------
    ✓ Test with known normal APs
    ✓ Test with configured rogue AP
    ✓ Test with hidden SSID
    ✓ Test with spoofed MAC (same OUI as legitimate)
    ✓ Test with unusual channels (13, 14)
    ✓ Test with rapid beacon intervals
    
    5. WIRESHARK CAPTURE FILTERS:
    -------------------------------------
    # Capture only WiFi management frames
    wlan.fc.type == 0
    
    # Capture beacon frames
    wlan.fc.type_subtype == 0x08
    
    # Capture probe responses
    wlan.fc.type_subtype == 0x05
    
    # Export as CSV from Wireshark:
    File -> Export Packet Dissections -> As CSV
    
    ⚠️  LEGAL NOTICE:
    Only test on networks you own or have permission to test!
    """)

if __name__ == "__main__":
    main()