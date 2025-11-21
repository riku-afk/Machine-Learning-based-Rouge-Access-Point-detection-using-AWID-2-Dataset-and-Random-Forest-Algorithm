# backend/rf_dataprep.py
# adding header for classifications
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder

# Paths
TRAIN_RAW_PATH = "data/datasets/1"
TEST_RAW_PATH = "data/datatest/1"
COL_NAMES_PATH = "col_names.txt"

TRAIN_OUT_PATH = "data/awid2_train_clean.csv"
TEST_OUT_PATH  = "data/awid2_test_clean.csv"

# === Load column names from file ===
with open(COL_NAMES_PATH, "r") as f:
    col_names = [line.strip() for line in f if line.strip()]

print(f"Loaded {len(col_names)} column names.")

# === Load datasets with headers ===
df_train = pd.read_csv(TRAIN_RAW_PATH, header=None, na_values="?", low_memory=False)
df_test  = pd.read_csv(TEST_RAW_PATH, header=None, na_values="?", low_memory=False)

if len(col_names) != df_train.shape[1]:
    raise ValueError(
        f"Number of headers ({len(col_names)}) does not match "
        f"train dataset columns ({df_train.shape[1]})."
    )

df_train.columns = col_names
df_test.columns  = col_names

print(f"Train dataset shape: {df_train.shape}")
print(f"Test dataset shape: {df_test.shape}")

# === Encode categorical columns (except 'class') ===
for dataset, name in [(df_train, "train"), (df_test, "test")]:
    obj_cols = dataset.select_dtypes(include=["object"]).columns.tolist()

    # Keep 'class' as text label
    if "class" in obj_cols:
        obj_cols.remove("class")

    print(f"{name} dataset: encoding {len(obj_cols)} categorical columns (excluding 'class').")

    for col in obj_cols:
        le = LabelEncoder()
        dataset[col] = le.fit_transform(dataset[col].astype(str))

# === Save cleaned datasets ===
df_train.to_csv(TRAIN_OUT_PATH, index=False)
df_test.to_csv(TEST_OUT_PATH, index=False)

print("✅ Cleaned datasets saved:")
print(f" - {TRAIN_OUT_PATH}")
print(f" - {TEST_OUT_PATH}")
print("Class column kept as string labels.")
