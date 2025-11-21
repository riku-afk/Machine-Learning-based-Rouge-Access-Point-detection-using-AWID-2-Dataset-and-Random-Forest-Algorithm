import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score
from datetime import datetime
import warnings
warnings.filterwarnings('ignore')

# Add some color for terminal output (optional, comment out if not needed)
class Colors:
    HEADER = '\033[95m'
    BLUE = '\033[94m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    RED = '\033[91m'
    ENDC = '\033[0m'
    BOLD = '\033[1m'

# --- Paths ---
TEST_CLEANED_PATH  = "data/datatest/awid2_test_clean.csv"
MODEL_OUT_PATH     = "data/models/random_forest_model.pkl"  #pipeline includes imputer+scaler
REPORT_OUT_PATH    = "data/models/classification_report.csv"
DETAILED_REPORT_PATH = "data/models/test_evaluation_report.txt"

print("\n" + "="*80)
print(" "*20 + Colors.BOLD + "ROGUE ACCESS POINT DETECTION SYSTEM" + Colors.ENDC)
print(" "*25 + "Model Evaluation Report")
print("="*80)

# --- 1. Load Data ---
print(f"\n{Colors.BLUE}[1/4] Loading Test Dataset...{Colors.ENDC}")
df_test = pd.read_csv(TEST_CLEANED_PATH)
target_class = df_test.columns[-1]
print(f"  ✓ Test samples loaded: {len(df_test):,}")
print(f"  ✓ Feature dimensions: {df_test.shape[1]-1}")

X_test = df_test.iloc[:, :-1]
y_test = df_test[target_class]

# Show class distribution
class_dist = y_test.value_counts()
print(f"\n{Colors.BLUE}[2/4] Test Set Distribution:{Colors.ENDC}")
for cls, count in class_dist.items():
    percentage = (count/len(y_test))*100
    bar_length = int(percentage/2)
    bar = "█" * bar_length
    
    # Map technical names to readable names
    display_name = {
        'impersonation': 'Rogue AP/Impersonation',
        'injection': 'Injection Attack',
        'flooding': 'Flooding Attack',
        'normal': 'Normal Traffic'
    }.get(cls, cls)
    
    print(f"  {display_name:25} {bar:50} {count:6,} ({percentage:5.1f}%)")

# --- 2. Load Model Pipeline ---
print(f"\n{Colors.BLUE}[3/4] Loading Trained Model Pipeline...{Colors.ENDC}")
pipeline = joblib.load(MODEL_OUT_PATH)
rf_model = pipeline.named_steps["rf"]  # extract RF for params display
print(f"  ✓ Pipeline (Imputer + Scaler + RF) loaded")
print(f"  ✓ Random Forest: {rf_model.n_estimators} trees, max_depth={rf_model.max_depth}")

# --- 3. Predict & Evaluate ---
print(f"\n{Colors.BLUE}[4/4] Running Predictions...{Colors.ENDC}")
y_pred = pipeline.predict(X_test)
print(f"  ✓ Predictions completed for {len(y_pred):,} samples")

# Calculate metrics
accuracy = accuracy_score(y_test, y_pred)
macro_f1 = f1_score(y_test, y_pred, average='macro')
weighted_f1 = f1_score(y_test, y_pred, average='weighted')

print("\n" + "="*80)
print(" "*25 + Colors.BOLD + Colors.GREEN + "EVALUATION RESULTS" + Colors.ENDC)
print("="*80)

# Overall Performance
print(f"\n{Colors.BOLD}Overall Performance Metrics:{Colors.ENDC}")
print(f"  • Overall Accuracy:     {accuracy*100:.2f}%")
print(f"  • Macro F1-Score:       {macro_f1:.3f}")
print(f"  • Weighted F1-Score:    {weighted_f1:.3f}")

# Detailed Classification Report
report = classification_report(y_test, y_pred, output_dict=True)

print(f"\n{Colors.BOLD}Per-Class Performance:{Colors.ENDC}")
print("-"*80)
print(f"{'Attack Type':<25} {'Precision':>12} {'Recall':>12} {'F1-Score':>12} {'Support':>12}")
print("-"*80)

# Map and display each class
class_mapping = {
    'impersonation': 'Rogue AP/Impersonation',
    'injection': 'Injection Attack',
    'flooding': 'Flooding Attack',
    'normal': 'Normal Traffic'
}

for cls in class_dist.index:
    if cls in report:
        metrics = report[cls]
        display_name = class_mapping.get(cls, cls)
        
        # Color code based on F1 score
        f1 = metrics['f1-score']
        if f1 >= 0.85:
            color = Colors.GREEN
        elif f1 >= 0.70:
            color = Colors.YELLOW
        else:
            color = Colors.RED
            
        print(f"{display_name:<25} {color}{metrics['precision']:>12.3f} "
              f"{metrics['recall']:>12.3f} {metrics['f1-score']:>12.3f}{Colors.ENDC} "
              f"{int(metrics['support']):>12,}")

print("-"*80)

# Confusion Matrix
print(f"\n{Colors.BOLD}Confusion Matrix:{Colors.ENDC}")
cm = confusion_matrix(y_test, y_pred)
classes = sorted(y_test.unique())

# Print header
print(f"\n{'Actual ↓ / Predicted →':<25}", end='')
for cls in classes:
    display_name = class_mapping.get(cls, cls)
    print(f"{display_name[:15]:>15}", end='')
print()
print("-"*100)

# Print matrix
for i, actual_class in enumerate(classes):
    display_name = class_mapping.get(actual_class, actual_class)
    print(f"{display_name:<25}", end='')
    for j, pred_class in enumerate(classes):
        value = cm[i][j]
        if i == j:  # Diagonal (correct predictions)
            print(f"{Colors.GREEN}{value:>15,}{Colors.ENDC}", end='')
        else:
            print(f"{value:>15,}", end='')
    print()

# Save reports
print(f"\n{Colors.BLUE}Saving Results...{Colors.ENDC}")
pd.DataFrame(report).transpose().to_csv(REPORT_OUT_PATH, index=True)
print(f"  ✓ Classification report saved to {REPORT_OUT_PATH}")

# Save detailed text report
with open(DETAILED_REPORT_PATH, 'w') as f:
    f.write("="*80 + "\n")
    f.write(" "*20 + "ROGUE ACCESS POINT DETECTION SYSTEM\n")
    f.write(" "*25 + "Model Evaluation Report\n")
    f.write(f" "*25 + f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
    f.write("="*80 + "\n\n")
    
    f.write("OVERALL PERFORMANCE METRICS\n")
    f.write("-"*40 + "\n")
    f.write(f"Overall Accuracy:     {accuracy*100:.2f}%\n")
    f.write(f"Macro F1-Score:       {macro_f1:.3f}\n")
    f.write(f"Weighted F1-Score:    {weighted_f1:.3f}\n\n")
    
    f.write("DETAILED CLASSIFICATION REPORT\n")
    f.write("-"*40 + "\n")
    f.write(classification_report(y_test, y_pred))
    
    f.write("\n\nCONFUSION MATRIX\n")
    f.write("-"*40 + "\n")
    for i, actual in enumerate(classes):
        for j, pred in enumerate(classes):
            f.write(f"True: {actual}, Predicted: {pred}: {cm[i][j]}\n")

print(f"  ✓ Detailed report saved to {DETAILED_REPORT_PATH}")

print("\n" + "="*80)
print(Colors.BOLD + "Academic Interpretation for Thesis:" + Colors.ENDC)
print("="*80)

if macro_f1 >= 0.70 and macro_f1 <= 0.85:
    print(f"\n{Colors.GREEN}✓ Model achieves realistic performance (F1: {macro_f1:.3f}){Colors.ENDC}")
    print("  This falls within the academically credible range of 0.70-0.85,")
    print("  demonstrating practical applicability without overfitting.")
elif macro_f1 > 0.85:
    print(f"\n{Colors.YELLOW}⚠ Model shows very high performance (F1: {macro_f1:.3f}){Colors.ENDC}")
    print("  Consider reviewing for potential overfitting or data leakage.")
else:
    print(f"\n{Colors.RED}⚠ Model performance below target (F1: {macro_f1:.3f}){Colors.ENDC}")
    print("  Consider additional feature engineering or hyperparameter tuning.")

print("\n" + "="*80)
print(f"Evaluation completed at {datetime.now().strftime('%H:%M:%S on %B %d, %Y')}")
print("="*80 + "\n")
