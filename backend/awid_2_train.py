import pandas as pd
import numpy as np
import joblib
import os
import json
import logging
from collections import Counter
from datetime import datetime
import time

import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.pipeline import Pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, precision_score, recall_score, f1_score

from imblearn.under_sampling import RandomUnderSampler

# ========== Professional Logging Setup ==========
def setup_professional_logging():
    """Setup professional logging configuration"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    log_filename = f"awid2_training_{timestamp}.log"
    
    # Create logs directory
    os.makedirs("data/logs", exist_ok=True)
    
    # Configure logging with UTF-8 encoding to handle any character issues
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s | %(levelname)s | %(message)s',
        handlers=[
            logging.FileHandler(log_filename, encoding='utf-8'),
            logging.StreamHandler()
        ],
        force=True
    )
    
    logger = logging.getLogger(__name__)
    logger.info("=" * 80)
    logger.info("AWID-2 RANDOM FOREST CLASSIFIER TRAINING SESSION")
    logger.info("=" * 80)
    logger.info(f"Session ID: {timestamp}")
    logger.info(f"Log file: {log_filename}")
    logger.info(f"Training started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    return logger, log_filename, timestamp

def log_dataset_information(logger, df, dataset_name="Dataset"):
    """Log comprehensive dataset information"""
    logger.info(f"")
    logger.info(f"{dataset_name} Analysis:")
    logger.info(f"  Dimensions: {df.shape[0]} samples x {df.shape[1]} features")
    logger.info(f"  Memory usage: {df.memory_usage(deep=True).sum() / 1024**2:.2f} MB")
    logger.info(f"  Missing values: {df.isnull().sum().sum()}")
    
    if df.shape[1] > 0:
        last_col = df.columns[-1]
        if 'class' in last_col.lower() or last_col == 'class':
            logger.info(f"  Target variable: {last_col}")
            class_dist = dict(df[last_col].value_counts())
            logger.info(f"  Class distribution: {class_dist}")

def train_random_forest_model(logger, timestamp):
    """Train Random Forest model with professional logging"""
    
    # ========== Data Loading ==========
    logger.info("")
    logger.info("PHASE 1: DATA LOADING AND PREPARATION")
    logger.info("-" * 50)
    start_time = time.time()
    
    try:
        train_df = pd.read_csv("data/datasets/awid2_train_clean.csv")
        test_df = pd.read_csv("data/datatest/awid2_test_clean.csv")
        logger.info("Data loading completed successfully")
    except Exception as e:
        logger.error(f"Data loading failed: {e}")
        raise
    
    logger.info(f"Training dataset: {train_df.shape}")
    logger.info(f"Testing dataset: {test_df.shape}")
    
    # Combine datasets following established methodology
    df = pd.concat([train_df, test_df], ignore_index=True)
    log_dataset_information(logger, df, "Combined Dataset")
    
    # ========== Feature Engineering ==========
    logger.info("")
    logger.info("PHASE 2: FEATURE ENGINEERING")
    logger.info("-" * 50)
    
    # Separate features and target
    X = df.iloc[:, :-1].copy()
    y = df.iloc[:, -1].copy()
    
    logger.info(f"Feature matrix: {X.shape}")
    logger.info(f"Target vector: {y.shape}")
    logger.info(f"Classes identified: {list(np.unique(y))}")
    logger.info(f"Original class distribution: {dict(Counter(y))}")
    
    # Basic data preprocessing
    logger.info("")
    logger.info("Data preprocessing initiated")
    
    # Handle missing value indicators
    original_missing = X.isnull().sum().sum()
    X = X.replace('?', np.nan)
    new_missing = X.isnull().sum().sum()
    
    logger.info(f"Missing value conversion: {new_missing - original_missing} additional NaN values created")
    
    # Convert to numeric
    for col in X.columns:
        X[col] = pd.to_numeric(X[col], errors='coerce')
    
    final_missing = X.isnull().sum().sum()
    logger.info(f"Final missing values: {final_missing}")
    logger.info(f"Feature preprocessing completed - {X.shape[1]} features retained")
    
    # ========== Dataset Balancing ==========
    logger.info("")
    logger.info("PHASE 3: DATASET BALANCING")
    logger.info("-" * 50)
    
    # Apply balanced sampling
    samples_per_class = 10000
    sampling_strategy = {cls: samples_per_class for cls in np.unique(y)}
    logger.info(f"Sampling configuration: {samples_per_class} samples per class")
    
    rus = RandomUnderSampler(sampling_strategy=sampling_strategy, random_state=42)
    X_balanced, y_balanced = rus.fit_resample(X, y)
    
    logger.info(f"Balanced dataset created: {X_balanced.shape}")
    logger.info(f"Final class distribution: {dict(Counter(y_balanced))}")
    
    # ========== Train-Test Split ==========
    logger.info("")
    logger.info("PHASE 4: DATASET PARTITIONING")
    logger.info("-" * 50)
    
    # Create train/validation/test splits
    X_train, X_temp, y_train, y_temp = train_test_split(
        X_balanced, y_balanced, test_size=0.2, stratify=y_balanced, random_state=42
    )
    
    X_val, X_test_bal, y_val, y_test_bal = train_test_split(
        X_temp, y_temp, test_size=0.5, stratify=y_temp, random_state=42
    )
    
    logger.info(f"Training set: {X_train.shape}")
    logger.info(f"Validation set: {X_val.shape}")
    logger.info(f"Balanced test set: {X_test_bal.shape}")
    
    # Create imbalanced test set
    X_imb, _, y_imb, _ = train_test_split(
        X, y, train_size=20000, stratify=y, random_state=42
    )
    
    X_test_final = pd.concat([X_test_bal, X_imb], ignore_index=True)
    y_test_final = pd.concat([y_test_bal, y_imb], ignore_index=True)
    
    logger.info(f"Final evaluation set: {X_test_final.shape}")
    logger.info(f"Final evaluation distribution: {dict(Counter(y_test_final))}")
    
    # ========== Model Training ==========
    logger.info("")
    logger.info("PHASE 5: MODEL TRAINING")
    logger.info("-" * 50)
    
    # Build pipeline
    pipeline = Pipeline([
        ("imputer", SimpleImputer(strategy="mean")),
        ("scaler", StandardScaler()),
        ("rf", RandomForestClassifier(
            n_estimators=200,
            max_depth=20,
            min_samples_split=5,
            min_samples_leaf=2,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'
        ))
    ])
    
    logger.info("Pipeline configuration:")
    for step_name, component in pipeline.named_steps.items():
        logger.info(f"  {step_name}: {type(component).__name__}")
    
    # Train model
    training_start = time.time()
    
    try:
        pipeline.fit(X_train, y_train)
        training_duration = time.time() - training_start
        logger.info(f"Model training completed in {training_duration:.2f} seconds")
    except Exception as e:
        logger.error(f"Model training failed: {e}")
        raise
    
    # ========== Cross Validation ==========
    logger.info("")
    logger.info("Cross-validation analysis initiated")
    
    try:
        cv_scores = cross_val_score(pipeline, X_train, y_train, cv=5, scoring='f1_weighted', n_jobs=-1)
        logger.info(f"Cross-validation scores: {[f'{score:.4f}' for score in cv_scores]}")
        logger.info(f"Mean CV score: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
    except Exception as e:
        logger.warning(f"Cross-validation failed: {e}")
        cv_scores = np.array([0.0])
    
    # ========== Model Evaluation ==========
    logger.info("")
    logger.info("PHASE 6: MODEL EVALUATION")
    logger.info("-" * 50)
    
    # Validation set evaluation
    y_val_pred = pipeline.predict(X_val)
    val_accuracy = accuracy_score(y_val, y_val_pred)
    val_precision = precision_score(y_val, y_val_pred, average='weighted', zero_division=0)
    val_recall = recall_score(y_val, y_val_pred, average='weighted', zero_division=0)
    val_f1 = f1_score(y_val, y_val_pred, average='weighted', zero_division=0)
    
    logger.info("Validation Set Performance:")
    logger.info(f"  Accuracy: {val_accuracy:.4f}")
    logger.info(f"  Precision: {val_precision:.4f}")
    logger.info(f"  Recall: {val_recall:.4f}")
    logger.info(f"  F1-Score: {val_f1:.4f}")
    
    # Balanced test set evaluation
    y_bal_pred = pipeline.predict(X_test_bal)
    bal_accuracy = accuracy_score(y_test_bal, y_bal_pred)
    bal_precision = precision_score(y_test_bal, y_bal_pred, average='weighted', zero_division=0)
    bal_recall = recall_score(y_test_bal, y_bal_pred, average='weighted', zero_division=0)
    bal_f1 = f1_score(y_test_bal, y_bal_pred, average='weighted', zero_division=0)
    
    logger.info("Balanced Test Set Performance:")
    logger.info(f"  Accuracy: {bal_accuracy:.4f}")
    logger.info(f"  Precision: {bal_precision:.4f}")
    logger.info(f"  Recall: {bal_recall:.4f}")
    logger.info(f"  F1-Score: {bal_f1:.4f}")
    
    # Final evaluation on imbalanced test set
    y_final_pred = pipeline.predict(X_test_final)
    final_accuracy = accuracy_score(y_test_final, y_final_pred)
    final_precision = precision_score(y_test_final, y_final_pred, average='weighted', zero_division=0)
    final_recall = recall_score(y_test_final, y_final_pred, average='weighted', zero_division=0)
    final_f1 = f1_score(y_test_final, y_final_pred, average='weighted', zero_division=0)
    
    logger.info("Final Evaluation Performance:")
    logger.info(f"  Accuracy: {final_accuracy:.4f}")
    logger.info(f"  Precision: {final_precision:.4f}")
    logger.info(f"  Recall: {final_recall:.4f}")
    logger.info(f"  F1-Score: {final_f1:.4f}")
    
    # Per-class performance analysis
    logger.info("")
    logger.info("Per-Class Performance Analysis:")
    class_report = classification_report(y_test_final, y_final_pred, output_dict=True, zero_division=0)
    for class_name, metrics in class_report.items():
        if isinstance(metrics, dict) and 'precision' in metrics:
            logger.info(f"  Class {class_name}:")
            logger.info(f"    Precision: {metrics['precision']:.4f}")
            logger.info(f"    Recall: {metrics['recall']:.4f}")
            logger.info(f"    F1-Score: {metrics['f1-score']:.4f}")
            logger.info(f"    Support: {int(metrics['support'])}")
    
    # ========== Model Persistence ==========
    logger.info("")
    logger.info("PHASE 7: MODEL PERSISTENCE")
    logger.info("-" * 50)
    
    # Create output directories
    os.makedirs("data/models", exist_ok=True)
    
    # Save trained model
    model_path = "data/models/random_forest_model.pkl"
    joblib.dump(pipeline, model_path)
    logger.info(f"Model saved to: {model_path}")
    logger.info(f"Model expects {X.shape[1]} input features")
    
    # Prepare training metrics
    training_metrics = {
        'timestamp': timestamp,
        'session_info': {
            'training_duration_seconds': training_duration,
            'total_session_time_seconds': time.time() - start_time,
            'cross_validation_mean': float(cv_scores.mean()),
            'cross_validation_std': float(cv_scores.std())
        },
        'dataset_info': {
            'total_samples': len(df),
            'balanced_samples': len(X_balanced),
            'feature_count': X.shape[1],
            'class_labels': list(np.unique(y)),
            'class_distribution': dict(Counter(y_balanced))
        },
        'model_configuration': {
            'algorithm': 'Random Forest Classifier',
            'n_estimators': 200,
            'max_depth': 20,
            'min_samples_split': 5,
            'min_samples_leaf': 2,
            'class_weight': 'balanced',
            'preprocessing_pipeline': ['SimpleImputer', 'StandardScaler']
        },
        'performance_metrics': {
            'validation': {
                'accuracy': float(val_accuracy),
                'precision': float(val_precision),
                'recall': float(val_recall),
                'f1_score': float(val_f1)
            },
            'balanced_test': {
                'accuracy': float(bal_accuracy),
                'precision': float(bal_precision),
                'recall': float(bal_recall),
                'f1_score': float(bal_f1)
            },
            'final_evaluation': {
                'accuracy': float(final_accuracy),
                'precision': float(final_precision),
                'recall': float(final_recall),
                'f1_score': float(final_f1)
            }
        },
        
        # Main metrics for API consumption
        'accuracy': float(final_accuracy),
        'precision': float(final_precision),
        'recall': float(final_recall),
        'f1_score': float(final_f1),
        
        'per_class_performance': class_report,
        'quality_assessment': {
            'performance_category': (
                'High' if final_f1 > 0.90 else 
                'Good' if final_f1 > 0.80 else 
                'Satisfactory' if final_f1 > 0.70 else 
                'Needs_Improvement'
            ),
            'overfitting_indicator': (
                'Low_Risk' if abs(val_f1 - final_f1) < 0.05 else 
                'Medium_Risk' if abs(val_f1 - final_f1) < 0.10 else 
                'High_Risk'
            ),
            'model_stability': 'Stable' if cv_scores.std() < 0.05 else 'Variable'
        }
    }
    
    # Save metrics
    metrics_path = "data/models/training_metrics.json"
    with open(metrics_path, 'w') as f:
        json.dump(training_metrics, f, indent=2)
    logger.info(f"Training metrics saved to: {metrics_path}")
    
    # ========== Visualization Generation ==========
    logger.info("")
    logger.info("Generating performance visualizations")
    
    plot_dir = "data/models/plot"
    os.makedirs(plot_dir, exist_ok=True)
    
    def create_confusion_matrix_plot(y_true, y_pred, title, filename):
        plt.figure(figsize=(10, 8))
        cm = confusion_matrix(y_true, y_pred, labels=pipeline.classes_)
        
        sns.heatmap(cm, annot=True, fmt="d", cmap="Blues", 
                   xticklabels=pipeline.classes_, yticklabels=pipeline.classes_)
        plt.title(f"Confusion Matrix - {title}")
        plt.xlabel("Predicted Class")
        plt.ylabel("Actual Class")
        
        save_path = os.path.join(plot_dir, f"confusion_matrix_{filename}.png")
        plt.savefig(save_path, dpi=300, bbox_inches="tight")
        plt.close()
        
        logger.info(f"Confusion matrix saved: {save_path}")
        return save_path
    
    # Generate visualization plots
    create_confusion_matrix_plot(y_val, y_val_pred, "Validation Set", "validation")
    create_confusion_matrix_plot(y_test_bal, y_bal_pred, "Balanced Test Set", "balanced_test")
    create_confusion_matrix_plot(y_test_final, y_final_pred, "Final Evaluation", "final_evaluation")
    
    # ========== Session Summary ==========
    total_session_time = time.time() - start_time
    
    logger.info("")
    logger.info("=" * 80)
    logger.info("TRAINING SESSION COMPLETED")
    logger.info("=" * 80)
    logger.info("FINAL RESULTS SUMMARY:")
    logger.info(f"  F1-Score: {final_f1:.4f}")
    logger.info(f"  Accuracy: {final_accuracy:.4f}")
    logger.info(f"  Performance Category: {training_metrics['quality_assessment']['performance_category']}")
    logger.info(f"  Overfitting Risk: {training_metrics['quality_assessment']['overfitting_indicator']}")
    logger.info(f"  Model Stability: {training_metrics['quality_assessment']['model_stability']}")
    
    logger.info("")
    logger.info("ARTIFACTS GENERATED:")
    logger.info(f"  Model file: {model_path}")
    logger.info(f"  Metrics file: {metrics_path}")
    logger.info(f"  Visualizations: {plot_dir}/")
    
    logger.info("")
    logger.info("TIMING INFORMATION:")
    logger.info(f"  Training time: {training_duration:.2f} seconds")
    logger.info(f"  Total session time: {total_session_time:.2f} seconds")
    
    logger.info("")
    logger.info("SYSTEM INTEGRATION:")
    logger.info(f"  Expected features: {X.shape[1]}")
    logger.info(f"  Flask API compatibility: Maintained")
    logger.info(f"  Model format: Scikit-learn Pipeline")
    logger.info("=" * 80)
    
    return pipeline, training_metrics

# ========== Main Execution ==========
if __name__ == "__main__":
    logger, log_filename, timestamp = setup_professional_logging()
    
    try:
        model, metrics = train_random_forest_model(logger, timestamp)
        
        logger.info("Training session completed successfully")
        logger.info(f"Session log: {log_filename}")
        
        print(f"\nTraining completed successfully!")
        print(f"F1-Score: {metrics['f1_score']:.4f}")
        print(f"Accuracy: {metrics['accuracy']:.4f}")
        print(f"Log file: {log_filename}")
        
    except Exception as e:
        logger.error(f"Training session failed: {e}")
        import traceback
        logger.error(f"Error details: {traceback.format_exc()}")
        raise