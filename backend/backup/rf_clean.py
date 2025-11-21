# TRAIN AND TEST SCRIPT

import pandas as pd
import joblib
from sklearn.model_selection import train_test_split, GridSearchCV
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
from imblearn.under_sampling import RandomUnderSampler

# --- Paths ---
TRAIN_CLEANED_PATH = "data/datasets/awid2_train_clean.csv"
TEST_CLEANED_PATH  = "data/datatest/awid2_test_clean.csv"

MODEL_OUT_PATH     = "data/models/random_forest_model.pkl"
IMPUTER_OUT_PATH   = "data/models/imputer.pkl"
FEATURES_OUT_PATH  = "data/models/feature_importance.csv"
REPORT_OUT_PATH    = "data/models/classification_report.csv"

# --- 1. Load Cleaned Data ---
df_train = pd.read_csv(TRAIN_CLEANED_PATH)
df_test  = pd.read_csv(TEST_CLEANED_PATH)

target_class = df_train.columns[-1]

X_train = df_train.iloc[:, :-1]
y_train = df_train[target_class]

X_test = df_test.iloc[:, :-1]
y_test = df_test[target_class]

# --- 2. Handle Missing Values ---
imputer = SimpleImputer(strategy="median")
X_train = imputer.fit_transform(X_train)
X_test  = imputer.transform(X_test)

feature_names = df_train.columns[:-1]

# --- 3. Handle Imbalance with RandomUnderSampler ---
rus = RandomUnderSampler(random_state=42)
X_train_bal, y_train_bal = rus.fit_resample(X_train, y_train)

print("Balanced training distribution:")
print(pd.Series(y_train_bal).value_counts())

# --- 4. Train Random Forest with GridSearchCV ---
param_grid = {
    "n_estimators": [50, 100],
    "max_depth": [10, 20, None],
    "min_samples_leaf": [1, 2, 4],
    "criterion": ["gini", "entropy"],
}

rf = RandomForestClassifier(random_state=42, class_weight="balanced")

grid_search = GridSearchCV(
    estimator=rf,
    param_grid=param_grid,
    cv=3,
    n_jobs=-1,
    verbose=2,
    scoring="f1_macro"
)

print("\nStarting GridSearchCV...")
grid_search.fit(X_train_bal, y_train_bal)
best_rf = grid_search.best_estimator_

print(f"\nBest parameters: {grid_search.best_params_}")

# --- 5. Evaluate on Test Set ---
y_pred = best_rf.predict(X_test)
report = classification_report(y_test, y_pred, output_dict=True)
print("\nClassification Report on Test Set:")
print(classification_report(y_test, y_pred))

# Save classification report to CSV
pd.DataFrame(report).transpose().to_csv(REPORT_OUT_PATH, index=True)
print(f"✅ Classification report saved to {REPORT_OUT_PATH}")

# --- 6. Feature Importance ---
importances = pd.Series(best_rf.feature_importances_, index=feature_names[:len(best_rf.feature_importances_)])
top_features = importances.sort_values(ascending=False).head(20)

print("\n=====Top 10 Important Features:======")
print(top_features)

# Save feature importances
importances.to_csv(FEATURES_OUT_PATH)
print(f"✅ Feature importances saved to {FEATURES_OUT_PATH}")

# --- 7. Save Model + Imputer ---
joblib.dump(best_rf, MODEL_OUT_PATH)
joblib.dump(imputer, IMPUTER_OUT_PATH)
print(f"✅ Model saved to {MODEL_OUT_PATH}")
print(f"✅ Imputer saved to {IMPUTER_OUT_PATH}")
