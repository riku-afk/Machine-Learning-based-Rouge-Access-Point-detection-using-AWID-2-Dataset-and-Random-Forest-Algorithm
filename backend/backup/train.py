#!/usr/bin/env python3
"""
Enhanced AWID-2 Random Forest Model Training Script with Visualization
Trains the model, generates comprehensive visualizations, and saves everything for audit.
"""

import pandas as pd
import joblib
import json
import logging
import os
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
from sklearn.model_selection import train_test_split, GridSearchCV, learning_curve
from sklearn.impute import SimpleImputer
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    classification_report, accuracy_score, precision_score, recall_score, 
    f1_score, roc_auc_score, confusion_matrix, precision_recall_curve
)
from imblearn.under_sampling import RandomUnderSampler
from collections import Counter
import warnings
warnings.filterwarnings('ignore')

# --- Configuration ---
TRAIN_DATA_PATH = "data/datasets/awid2_train_clean.csv"
MODEL_OUT_PATH = "data/models/random_forest_model.pkl"
IMPUTER_OUT_PATH = "data/models/imputer.pkl"
FEATURES_OUT_PATH = "data/models/feature_importance.csv"
METRICS_OUT_PATH = "data/models/training_metrics.json"
PLOTS_DIR = "data/visualizations"

# Create plots directory
os.makedirs(PLOTS_DIR, exist_ok=True)

# Set up logging
log_filename = f"awid2_training_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s | %(levelname)s | %(message)s',
    handlers=[
        logging.FileHandler(log_filename),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

# Set matplotlib style
plt.style.use('seaborn-v0_8')
sns.set_palette("husl")

def create_comprehensive_dashboard(model, X_train_bal, y_train_bal, X_val, y_val, y_val_pred, 
                                 feature_importances, class_names, original_dist, balanced_dist):
    """Create a comprehensive training analysis dashboard"""
    
    fig = plt.figure(figsize=(20, 16))
    
    # 1. Learning Curves (Top Left)
    plt.subplot(3, 3, 1)
    train_sizes, train_scores, val_scores = learning_curve(
        model, X_train_bal, y_train_bal, cv=3, n_jobs=-1,
        train_sizes=np.linspace(0.1, 1.0, 10), scoring='f1_macro'
    )
    
    train_mean = np.mean(train_scores, axis=1)
    train_std = np.std(train_scores, axis=1)
    val_mean = np.mean(val_scores, axis=1)
    val_std = np.std(val_scores, axis=1)
    
    plt.plot(train_sizes, train_mean, 'o-', color='blue', label='Training')
    plt.fill_between(train_sizes, train_mean - train_std, train_mean + train_std, alpha=0.1, color='blue')
    plt.plot(train_sizes, val_mean, 'o-', color='red', label='Validation')
    plt.fill_between(train_sizes, val_mean - val_std, val_mean + val_std, alpha=0.1, color='red')
    plt.title('Learning Curve Analysis')
    plt.xlabel('Training Set Size')
    plt.ylabel('F1-Score (Macro)')
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    # 2. Feature Importance (Top Middle)
    plt.subplot(3, 3, 2)
    top_features = feature_importances.head(10)
    colors = plt.cm.Reds(np.linspace(0.4, 0.8, len(top_features)))
    bars = plt.barh(range(len(top_features)), top_features.values, color=colors)
    plt.yticks(range(len(top_features)), top_features.index)
    plt.title('Top 10 Most Important Features')
    plt.xlabel('Importance')
    plt.gca().invert_yaxis()
    
    # Add value labels on bars
    for i, (bar, value) in enumerate(zip(bars, top_features.values)):
        plt.text(value + 0.001, bar.get_y() + bar.get_height()/2, 
                f'{value:.3f}', va='center', fontsize=8)
    
    # 3. Dataset Balance Comparison (Top Right)
    plt.subplot(3, 3, 3)
    x = np.arange(len(class_names))
    width = 0.35
    
    original_counts = [original_dist.get(cls, 0) for cls in class_names]
    balanced_counts = [balanced_dist.get(cls, 0) for cls in class_names]
    
    plt.bar(x - width/2, [c/1000 for c in original_counts], width, 
           label='Original', color='lightcoral', alpha=0.8)
    plt.bar(x + width/2, [c/1000 for c in balanced_counts], width, 
           label='Balanced', color='lightblue', alpha=0.8)
    
    plt.title('Dataset Balance Comparison')
    plt.ylabel('Number of Samples (1e6)')
    plt.xlabel('Classes')
    plt.xticks(x, class_names, rotation=45)
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    # 4. Training Confusion Matrix (Middle Left)
    plt.subplot(3, 3, 4)
    y_train_pred = model.predict(X_train_bal)
    cm_train = confusion_matrix(y_train_bal, y_train_pred)
    
    sns.heatmap(cm_train, annot=True, fmt='d', cmap='Blues', 
                xticklabels=class_names, yticklabels=class_names)
    plt.title('Training Confusion Matrix')
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    
    # 5. Per-Class F1-Score Performance (Middle Middle)
    plt.subplot(3, 3, 5)
    class_report = classification_report(y_val, y_val_pred, output_dict=True)
    f1_scores = [class_report[str(cls)]['f1-score'] for cls in class_names if str(cls) in class_report]
    
    bars = plt.bar(range(len(class_names)), f1_scores, color='lightgreen', alpha=0.8)
    plt.axhline(y=0.7, color='red', linestyle='--', alpha=0.7, label='Minimum Target')
    plt.axhline(y=0.85, color='green', linestyle='--', alpha=0.7, label='Good Performance')
    
    plt.title('Per-Class F1-Score Performance')
    plt.ylabel('F1-Score')
    plt.xlabel('Classes')
    plt.xticks(range(len(class_names)), class_names, rotation=45)
    plt.ylim(0, 1.1)
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    # Add value labels on bars
    for bar, score in zip(bars, f1_scores):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f'{score:.3f}', ha='center', va='bottom', fontsize=9)
    
    # 6. OOB Score Comparison (Middle Right)
    plt.subplot(3, 3, 6)
    oob_score = getattr(model, 'oob_score_', None)
    if oob_score is not None:
        training_score = accuracy_score(y_train_bal, y_train_pred)
        scores = [oob_score, training_score]
        labels = ['OOB Score', 'Training Score']
        colors = ['orange', 'blue']
        
        bars = plt.bar(labels, scores, color=colors, alpha=0.8)
        plt.title('OOB Score > 1.000')
        plt.ylabel('Score')
        plt.ylim(0, 1.1)
        
        for bar, score in zip(bars, scores):
            plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                    f'{score:.3f}', ha='center', va='bottom', fontsize=12)
    else:
        plt.text(0.5, 0.5, 'OOB Score\nNot Available', ha='center', va='center',
                transform=plt.gca().transAxes, fontsize=14)
        plt.title('OOB Score Not Available')
    
    # 7. Detection Rate by Attack Type (Bottom Left)
    plt.subplot(3, 3, 7)
    attack_detection_rates = []
    attack_names = []
    
    for cls in class_names:
        if cls != 'normal':
            cls_mask = (y_val == cls)
            if np.sum(cls_mask) > 0:
                cls_correct = np.sum((y_val == y_val_pred) & cls_mask)
                detection_rate = cls_correct / np.sum(cls_mask) * 100
                attack_detection_rates.append(detection_rate)
                attack_names.append(cls)
    
    if attack_detection_rates:
        bars = plt.bar(range(len(attack_names)), attack_detection_rates, 
                      color='teal', alpha=0.8)
        plt.title('Detection Rate by Attack Type')
        plt.ylabel('Detection Rate (%)')
        plt.xlabel('Attack Type')
        plt.xticks(range(len(attack_names)), attack_names, rotation=45)
        plt.ylim(0, 110)
        
        # Add percentage labels
        for bar, rate in zip(bars, attack_detection_rates):
            plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                    f'{rate:.1f}%', ha='center', va='bottom', fontsize=9)
    
    # 8. Precision vs Recall Trade-off (Bottom Middle)
    plt.subplot(3, 3, 8)
    # For binary classification or macro average
    if len(class_names) == 2:
        y_val_proba = model.predict_proba(X_val)[:, 1]
        precision, recall, _ = precision_recall_curve(y_val == class_names[1], y_val_proba)
        plt.plot(recall, precision, color='blue', alpha=0.8)
        plt.title('Precision vs Recall Trade-off')
        plt.xlabel('Recall')
        plt.ylabel('Precision')
        plt.grid(True, alpha=0.3)
    else:
        # Show average precision and recall for each class
        precisions = [class_report[str(cls)]['precision'] for cls in class_names if str(cls) in class_report]
        recalls = [class_report[str(cls)]['recall'] for cls in class_names if str(cls) in class_report]
        
        plt.scatter(recalls, precisions, s=100, alpha=0.7)
        for i, cls in enumerate(class_names):
            if str(cls) in class_report:
                plt.annotate(str(cls), (recalls[i], precisions[i]), 
                           xytext=(5, 5), textcoords='offset points', fontsize=8)
        
        plt.title('Precision vs Recall Trade-off')
        plt.xlabel('Recall')
        plt.ylabel('Precision')
        plt.grid(True, alpha=0.3)
        plt.xlim(0, 1)
        plt.ylim(0, 1)
    
    # 9. Feature Importance Distribution (Bottom Right)
    plt.subplot(3, 3, 9)
    plt.hist(feature_importances.values, bins=50, color='skyblue', alpha=0.7, edgecolor='black')
    plt.axvline(feature_importances.mean(), color='red', linestyle='--', 
                label=f'Mean: {feature_importances.mean():.4f}')
    plt.title('Feature Importance Distribution')
    plt.xlabel('Feature Importance')
    plt.ylabel('Number of Features')
    plt.legend()
    plt.grid(True, alpha=0.3)
    
    plt.tight_layout()
    dashboard_path = os.path.join(PLOTS_DIR, 'awid2_training_dashboard.png')
    plt.savefig(dashboard_path, dpi=300, bbox_inches='tight')
    plt.close()
    
    logger.info(f"VISUALIZATION | Training dashboard saved to {dashboard_path}")
    return dashboard_path

def log_system_info():
    """Log system and environment information"""
    import platform
    import psutil
    
    logger.info("="*70)
    logger.info("AWID-2 RANDOM FOREST TRAINING SESSION STARTED")
    logger.info("="*70)
    logger.info(f"SYSTEM_INFO | Platform: {platform.system()} {platform.release()}")
    logger.info(f"SYSTEM_INFO | Python: {platform.python_version()}")
    logger.info(f"SYSTEM_INFO | CPU Cores: {psutil.cpu_count()}")
    logger.info(f"SYSTEM_INFO | Memory: {psutil.virtual_memory().total / (1024**3):.1f} GB")
    logger.info(f"SYSTEM_INFO | Timestamp: {datetime.now().isoformat()}")

def log_data_info(df, dataset_name):
    """Log dataset information"""
    logger.info(f"DATASET_INFO | {dataset_name} Shape: {df.shape}")
    logger.info(f"DATASET_INFO | {dataset_name} Features: {df.shape[1] - 1}")
    logger.info(f"DATASET_INFO | {dataset_name} Samples: {df.shape[0]}")
    
    # Class distribution
    target_col = df.columns[-1]
    class_dist = df[target_col].value_counts().to_dict()
    logger.info(f"DATASET_INFO | {dataset_name} Class Distribution: {class_dist}")
    
    # Missing values
    missing_count = df.isnull().sum().sum()
    missing_pct = (missing_count / (df.shape[0] * df.shape[1])) * 100
    logger.info(f"DATASET_INFO | {dataset_name} Missing Values: {missing_count} ({missing_pct:.2f}%)")

def main():
    """Main training function with visualization generation"""
    training_start_time = datetime.now()
    
    try:
        log_system_info()
        
        # --- 1. Load Training Data ---
        logger.info("TRAINING_START | Loading training dataset...")
        
        if not os.path.exists(TRAIN_DATA_PATH):
            logger.error(f"TRAINING_ERROR | Training data not found: {TRAIN_DATA_PATH}")
            return False
        
        df_train = pd.read_csv(TRAIN_DATA_PATH)
        log_data_info(df_train, "Training")
        logger.info(f"TRAINING_PROGRESS | Successfully loaded {len(df_train)} training samples")
        
        # Prepare features and target
        target_class = df_train.columns[-1]
        X_train = df_train.iloc[:, :-1]
        y_train = df_train[target_class]
        
        feature_names = X_train.columns.tolist()
        class_names = sorted(y_train.unique())
        logger.info(f"FEATURE_ANALYSIS | Total features: {len(feature_names)}")
        logger.info(f"FEATURE_ANALYSIS | Target variable: {target_class}")
        logger.info(f"FEATURE_ANALYSIS | Classes: {class_names}")
        
        # --- 2. Handle Missing Values ---
        logger.info("PREPROCESSING | Handling missing values with median imputation...")
        
        imputer = SimpleImputer(strategy="median")
        X_train_imputed = imputer.fit_transform(X_train)
        
        missing_before = X_train.isnull().sum().sum()
        logger.info(f"PREPROCESSING | Missing values before imputation: {missing_before}")
        logger.info(f"PREPROCESSING | Missing values after imputation: 0")
        
        # --- 3. Handle Class Imbalance ---
        logger.info("PREPROCESSING | Handling class imbalance with RandomUnderSampler...")
        
        original_dist = Counter(y_train)
        logger.info(f"PREPROCESSING | Original class distribution: {dict(original_dist)}")
        
        rus = RandomUnderSampler(random_state=42)
        X_train_balanced, y_train_balanced = rus.fit_resample(X_train_imputed, y_train)
        
        balanced_dist = Counter(y_train_balanced)
        logger.info(f"PREPROCESSING | Balanced class distribution: {dict(balanced_dist)}")
        logger.info(f"PREPROCESSING | Training samples after balancing: {len(X_train_balanced)}")
        
        # Create validation split for visualization
        X_train_split, X_val, y_train_split, y_val = train_test_split(
            X_train_balanced, y_train_balanced, test_size=0.2, random_state=42, stratify=y_train_balanced
        )
        
        # --- 4. Model Training with GridSearch ---
        logger.info("MODEL_TRAINING | Starting Random Forest training with GridSearchCV...")
        
        param_grid = {
            "n_estimators": [50, 100],
            "max_depth": [10, 20, None],
            "min_samples_leaf": [1, 2, 4],
            "criterion": ["gini", "entropy"],
            "bootstrap": [True]  # Enable OOB scoring
        }
        
        logger.info(f"MODEL_TRAINING | Parameter grid: {param_grid}")
        
        rf = RandomForestClassifier(random_state=42, class_weight="balanced", oob_score=True)
        
        grid_search = GridSearchCV(
            estimator=rf,
            param_grid=param_grid,
            cv=3,
            n_jobs=-1,
            verbose=0,
            scoring="f1_macro"
        )
        
        model_training_start = datetime.now()
        logger.info(f"MODEL_TRAINING | GridSearchCV started at {model_training_start.isoformat()}")
        
        grid_search.fit(X_train_split, y_train_split)
        best_rf = grid_search.best_estimator_
        
        model_training_end = datetime.now()
        training_duration = (model_training_end - model_training_start).total_seconds()
        
        logger.info(f"MODEL_TRAINING | GridSearchCV completed in {training_duration:.2f} seconds")
        logger.info(f"MODEL_TRAINING | Best parameters: {grid_search.best_params_}")
        logger.info(f"MODEL_TRAINING | Best CV score (F1-macro): {grid_search.best_score_:.4f}")
        
        if hasattr(best_rf, 'oob_score_'):
            logger.info(f"MODEL_TRAINING | OOB Score: {best_rf.oob_score_:.4f}")
        
        # --- 5. Validation Performance ---
        logger.info("MODEL_EVALUATION | Evaluating model on validation set...")
        
        y_val_pred = best_rf.predict(X_val)
        val_accuracy = accuracy_score(y_val, y_val_pred)
        val_precision = precision_score(y_val, y_val_pred, average='weighted')
        val_recall = recall_score(y_val, y_val_pred, average='weighted')
        val_f1 = f1_score(y_val, y_val_pred, average='weighted')
        
        logger.info(f"MODEL_PERFORMANCE | Validation Accuracy: {val_accuracy:.4f}")
        logger.info(f"MODEL_PERFORMANCE | Validation Precision: {val_precision:.4f}")
        logger.info(f"MODEL_PERFORMANCE | Validation Recall: {val_recall:.4f}")
        logger.info(f"MODEL_PERFORMANCE | Validation F1-Score: {val_f1:.4f}")
        
        # --- 6. Feature Importance Analysis ---
        logger.info("FEATURE_ANALYSIS | Analyzing feature importance...")
        
        feature_importances = pd.Series(
            best_rf.feature_importances_, 
            index=feature_names[:len(best_rf.feature_importances_)]
        ).sort_values(ascending=False)
        
        top_20_features = feature_importances.head(20)
        
        logger.info("FEATURE_ANALYSIS | Top 10 Most Important Features:")
        for idx, (feature, importance) in enumerate(top_20_features.head(10).items(), 1):
            logger.info(f"FEATURE_ANALYSIS | {idx:2d}. {feature}: {importance:.4f}")
        
        # Save feature importances
        feature_importances.to_csv(FEATURES_OUT_PATH)
        logger.info(f"FEATURE_ANALYSIS | Feature importance saved to {FEATURES_OUT_PATH}")
        
        # --- 7. Generate Comprehensive Visualizations ---
        logger.info("VISUALIZATION | Generating comprehensive training dashboard...")
        
        dashboard_path = create_comprehensive_dashboard(
            best_rf, X_train_split, y_train_split, X_val, y_val, y_val_pred,
            feature_importances, class_names, original_dist, balanced_dist
        )
        
        # --- 8. Save Model and Components ---
        logger.info("MODEL_SAVING | Saving trained model and preprocessing components...")
        
        # Retrain on full balanced dataset for final model
        best_rf.fit(X_train_balanced, y_train_balanced)
        
        # Create directories if they don't exist
        os.makedirs(os.path.dirname(MODEL_OUT_PATH), exist_ok=True)
        os.makedirs(os.path.dirname(IMPUTER_OUT_PATH), exist_ok=True)
        os.makedirs(os.path.dirname(METRICS_OUT_PATH), exist_ok=True)
        
        # Save model and imputer
        joblib.dump(best_rf, MODEL_OUT_PATH)
        joblib.dump(imputer, IMPUTER_OUT_PATH)
        
        logger.info(f"MODEL_SAVING | Model saved to {MODEL_OUT_PATH}")
        logger.info(f"MODEL_SAVING | Imputer saved to {IMPUTER_OUT_PATH}")
        
        # --- 9. Save Training Metrics ---
        training_end_time = datetime.now()
        total_training_time = (training_end_time - training_start_time).total_seconds()
        
        def convert_numpy_types(obj):
            """Convert numpy types to native Python types for JSON serialization"""
            if isinstance(obj, np.integer):
                return int(obj)
            elif isinstance(obj, np.floating):
                return float(obj)
            elif isinstance(obj, np.ndarray):
                return obj.tolist()
            elif isinstance(obj, dict):
                return {k: convert_numpy_types(v) for k, v in obj.items()}
            elif isinstance(obj, list):
                return [convert_numpy_types(item) for item in obj]
            return obj
        
        training_metrics = {
            "timestamp": training_end_time.isoformat(),
            "training_duration_seconds": float(total_training_time),
            "training_duration_formatted": f"{total_training_time:.2f} seconds",
            "dataset_info": {
                "training_file": TRAIN_DATA_PATH,
                "original_samples": int(len(df_train)),
                "balanced_samples": int(len(X_train_balanced)),
                "features": int(len(feature_names)),
                "target_variable": target_class,
                "class_names": [str(cls) for cls in class_names],
                "original_distribution": {str(k): int(v) for k, v in original_dist.items()},
                "balanced_distribution": {str(k): int(v) for k, v in balanced_dist.items()}
            },
            "model_info": {
                "algorithm": "RandomForestClassifier",
                "best_parameters": convert_numpy_types(grid_search.best_params_),
                "cv_score": float(grid_search.best_score_),
                "oob_score": float(getattr(best_rf, 'oob_score_', 0.0)) if getattr(best_rf, 'oob_score_', None) is not None else None,
                "cv_folds": 3,
                "scoring_metric": "f1_macro"
            },
            "models": {
                "random_forest": {
                    "accuracy": float(val_accuracy),
                    "precision": float(val_precision),
                    "recall": float(val_recall),
                    "f1_score": float(val_f1)
                }
            },
            "preprocessing": {
                "imputation_strategy": "median",
                "balancing_method": "RandomUnderSampler",
                "missing_values_handled": int(missing_before)
            },
            "feature_analysis": {
                "total_features": int(len(feature_names)),
                "top_10_features": {str(k): float(v) for k, v in top_20_features.head(10).items()}
            },
            "visualizations": {
                "training_dashboard": dashboard_path
            },
            "model_files": {
                "model_path": MODEL_OUT_PATH,
                "imputer_path": IMPUTER_OUT_PATH,
                "features_path": FEATURES_OUT_PATH,
                "metrics_path": METRICS_OUT_PATH
            }
        }
        
        # Convert any remaining numpy types
        training_metrics = convert_numpy_types(training_metrics)
        
        # Save metrics
        with open(METRICS_OUT_PATH, 'w') as f:
            json.dump(training_metrics, f, indent=2)
        
        logger.info(f"TRAINING_METRICS | Metrics saved to {METRICS_OUT_PATH}")
        
        # --- 10. Training Complete ---
        logger.info("="*70)
        logger.info("TRAINING_COMPLETE | Model training finished successfully!")
        logger.info(f"TRAINING_COMPLETE | Total training time: {total_training_time:.2f} seconds")
        logger.info(f"TRAINING_COMPLETE | Validation F1-Score: {val_f1:.4f}")
        logger.info(f"TRAINING_COMPLETE | Training dashboard: {dashboard_path}")
        logger.info(f"TRAINING_COMPLETE | Log file: {log_filename}")
        logger.info("="*70)
        
        return True
        
    except Exception as e:
        logger.error(f"TRAINING_ERROR | Training failed: {str(e)}")
        logger.error(f"TRAINING_ERROR | Exception type: {type(e).__name__}")
        import traceback
        logger.error(f"TRAINING_ERROR | Traceback: {traceback.format_exc()}")
        return False

if __name__ == "__main__":
    success = main()
    if success:
        print(f"\n✅ Training completed successfully! Check {log_filename} for detailed logs.")
        print(f"📊 Training dashboard saved to {PLOTS_DIR}/awid2_training_dashboard.png")
    else:
        print(f"\n❌ Training failed! Check {log_filename} for error details.")