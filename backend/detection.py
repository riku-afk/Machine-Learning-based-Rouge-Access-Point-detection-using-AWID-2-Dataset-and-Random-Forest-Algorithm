import pandas as pd
import joblib
import numpy as np
from collections import Counter
import warnings
warnings.filterwarnings('ignore')

# --- Paths ---
CAPTURED_CSV_PATH = "captured_packets.csv"
MODEL_PATH = "data/models/random_forest_model.pkl"

print("="*70)
print("ROGUE ACCESS POINT DETECTION SYSTEM")
print("Analyzing Captured Network Packets")
print("="*70)

# --- 1. Load Captured Data ---
print("\n[1] Loading captured packets...")
try:
    df_captured = pd.read_csv(CAPTURED_CSV_PATH)
    print(f"✓ Loaded {len(df_captured)} packets from {CAPTURED_CSV_PATH}")
except FileNotFoundError:
    print(f"✗ Error: Could not find {CAPTURED_CSV_PATH}")
    print("  Please run the converter.py first to generate this file.")
    exit(1)

# Remove the class column (it's all '?' anyway)
if 'class' in df_captured.columns:
    X_captured = df_captured.drop('class', axis=1)
else:
    X_captured = df_captured

# Show data info
print(f"✓ Feature dimensions: {X_captured.shape}")

# --- 2. Load Model (Pipeline includes imputer + scaler + RF) ---
print("\n[2] Loading detection model...")
try:
    model = joblib.load(MODEL_PATH)
    print(f"✓ Random Forest pipeline loaded from {MODEL_PATH}")
except FileNotFoundError:
    print(f"✗ Error: Could not find {MODEL_PATH}")
    exit(1)

# --- 3. Preprocess Data ---
print("\n[3] Preprocessing captured data...")

# Replace '?' with NaN
X_captured = X_captured.replace('?', np.nan)

# Convert MAC addresses to numeric (if present)
mac_columns = ['wlan.sa', 'wlan.da', 'wlan.ta', 'wlan.ra', 'wlan.bssid']
for col in mac_columns:
    if col in X_captured.columns:
        def mac_to_numeric(mac):
            if pd.isna(mac) or mac == '?':
                return np.nan
            if isinstance(mac, str) and ':' in mac:
                try:
                    return int(mac.replace(':', ''), 16)
                except:
                    return np.nan
            return mac
        X_captured[col] = X_captured[col].apply(mac_to_numeric)

# Convert all columns to numeric
X_captured = X_captured.apply(pd.to_numeric, errors='coerce')

print(f"✓ Converted all features to numeric format")
print(f"✓ Missing value ratio: {X_captured.isna().sum().sum() / (X_captured.shape[0] * X_captured.shape[1]):.2%}")

# --- 4. Run Detection (Pipeline handles imputation internally) ---
print("\n[4] Running attack detection...")
predictions = model.predict(X_captured)
print(f"✓ Detection complete for {len(predictions)} packets")

# --- 5. Analyze Results ---
print("\n" + "="*70)
print("DETECTION RESULTS")
print("="*70)

prediction_counts = Counter(predictions)
total_packets = len(predictions)

# Define attack types (based on AWID-2 dataset classes)
attack_types = {
    'normal': 'Normal Traffic',
    'injection': 'Injection Attack',
    'flooding': 'Flooding Attack',
    'impersonation': 'Impersonation Attack',
    'Evil Twin': 'Evil Twin Attack',
    'Rogue AP': 'Rogue Access Point'
}

print(f"\nTotal Packets Analyzed: {total_packets}")
print("-" * 50)

# Sort by count (highest first)
sorted_predictions = sorted(prediction_counts.items(), key=lambda x: x[1], reverse=True)

for pred_class, count in sorted_predictions:
    percentage = (count / total_packets) * 100
    friendly_name = attack_types.get(pred_class, pred_class)
    if pred_class.lower() == 'normal':
        status = "✓"
    else:
        status = "⚠"
    print(f"{status} {friendly_name:25} : {count:4} / {total_packets} ({percentage:6.2f}%)")

# --- 6. Security Summary ---
print("\n" + "="*70)
print("SECURITY SUMMARY")
print("="*70)

normal_count = prediction_counts.get('normal', 0)
attack_count = total_packets - normal_count
attack_percentage = (attack_count / total_packets) * 100 if total_packets > 0 else 0

if attack_count == 0:
    print("✓ Network Status: SECURE")
    print("  No malicious activity detected in captured packets.")
else:
    print("⚠ Network Status: THREATS DETECTED")
    print(f"  Malicious Packets: {attack_count} / {total_packets} ({attack_percentage:.2f}%)")
    print(f"  Normal Packets:    {normal_count} / {total_packets} ({(normal_count/total_packets)*100:.2f}%)")
    print("\n  Detected Attack Types:")
    for pred_class, count in sorted_predictions:
        if pred_class.lower() != 'normal':
            friendly_name = attack_types.get(pred_class, pred_class)
            print(f"    • {friendly_name}: {count} packets")

# --- 7. Packet-Level Details (Optional) ---
print("\n" + "="*70)
print("PACKET-LEVEL ANALYSIS (First 10 packets)")
print("="*70)

results_df = df_captured.copy()
results_df['prediction'] = predictions
results_df['is_attack'] = results_df['prediction'] != 'normal'

print("\nPacket | Prediction        | Frame Length | Signal Strength")
print("-" * 60)
for idx in range(min(10, len(results_df))):
    row = results_df.iloc[idx]
    pred = row['prediction']
    frame_len = row.get('frame.len', '?')
    signal = row.get('radiotap.dbm_antsignal', '?')
    indicator = "✓" if pred.lower() == 'normal' else "⚠"
    print(f"{idx+1:6} | {indicator} {pred:15} | {str(frame_len):12} | {str(signal):15}")

# --- 8. Save Results ---
print("\n" + "="*70)
print("SAVING RESULTS")
print("="*70)

output_file = "detection_results.csv"
results_df.to_csv(output_file, index=False)
print(f"✓ Detailed results saved to: {output_file}")

summary_file = "detection_summary.txt"
with open(summary_file, 'w') as f:
    f.write("ROGUE ACCESS POINT DETECTION SUMMARY\n")
    f.write("="*50 + "\n\n")
    f.write(f"Total Packets Analyzed: {total_packets}\n")
    f.write(f"Normal Traffic: {normal_count} ({(normal_count/total_packets)*100:.2f}%)\n")
    f.write(f"Attack Traffic: {attack_count} ({attack_percentage:.2f}%)\n")
    f.write("\nDetection Breakdown:\n")
    for pred_class, count in sorted_predictions:
        friendly_name = attack_types.get(pred_class, pred_class)
        percentage = (count / total_packets) * 100
        f.write(f"  {friendly_name}: {count} ({percentage:.2f}%)\n")

print(f"✓ Summary saved to: {summary_file}")

print("\n" + "="*70)
print("DETECTION COMPLETE")
print("="*70)
