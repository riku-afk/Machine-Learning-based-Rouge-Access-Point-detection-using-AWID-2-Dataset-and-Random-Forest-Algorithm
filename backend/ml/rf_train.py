# backend/rf_trainer.py

import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from sklearn.model_selection import train_test_split

# === Paths ===
TRAIN_CLEAN_PATH = "data/awid2_train_clean.csv"
TEST_CLEAN_PATH  = "data/awid2_test_clean.csv"

# === Parameters ===
MAX_TRAIN_SIZE = 300_000
LABEL_COL = "class"  # Make sure this matches AWID's label column name

# === Load datasets ===
print("Loading cleaned datasets...")
df_train = pd.read_csv(TRAIN_CLEAN_PATH)
df_test  = pd.read_csv(TEST_CLEAN_PATH)

print(f"Train dataset shape: {df_train.shape}")
print(f"Test dataset shape: {df_test.shape}")

# === Ensure label column exists ===
if LABEL_COL not in df_train.columns:
    raise ValueError(f"Label column '{LABEL_COL}' not found in train dataset.")

# === Separate classes ===
attack_df = df_train[df_train[LABEL_COL] != "normal"]
normal_df = df_train[df_train[LABEL_COL] == "normal"]

print(f"Attack samples: {len(attack_df)}")
print(f"Normal samples: {len(normal_df)}")

# === Build reduced train set ===
# Keep all attacks, fill remaining with random normals
attack_count = len(attack_df)
remaining = MAX_TRAIN_SIZE - attack_count

if remaining <= 0:
    print("⚠️ Attack samples already exceed cap! Using all attack data only.")
    reduced_train = attack_df.sample(n=MAX_TRAIN_SIZE, random_state=42)
else:
    normal_sample = normal_df.sample(n=remaining, random_state=42)
    reduced_train = pd.concat([attack_df, normal_sample])

print(f"Reduced train dataset size: {len(reduced_train)}")

# === Split features & labels ===
X_train = reduced_train.drop(columns=[LABEL_COL])
y_train = reduced_train[LABEL_COL]

X_test = df_test.drop(columns=[LABEL_COL])
y_test = df_test[LABEL_COL]

# === Train Random Forest ===
print("Training Random Forest...")
rf = RandomForestClassifier(
    n_estimators=100,
    max_depth=None,
    random_state=42,
    class_weight="balanced",
    n_jobs=-1
)
rf.fit(X_train, y_train)

# === Evaluate ===
print("\n=== Evaluation on Test Set ===")
y_pred = rf.predict(X_test)
print(classification_report(y_test, y_pred))

# === Feature Importances ===
print("\n=== Top 15 Important Features ===")
importances = pd.Series(rf.feature_importances_, index=X_train.columns)
print(importances.sort_values(ascending=False).head(15))
