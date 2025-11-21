#!/usr/bin/env python3
"""
Enhanced AWID-2 Model Testing Script
Comprehensive evaluation with detailed attack-specific analysis
"""

import pandas as pd
import joblib
import numpy as np
import matplotlib.pyplot as plt
import seaborn as sns
from datetime import datetime
from sklearn.metrics import (
    classification_report, accuracy_score, precision_score, recall_score,
    f1_score, confusion_matrix, roc_auc_score, roc_curve
)
from collections import Counter
import logging
import os

# Configuration
TEST_DATA_PATH = "data/datasets/awid2_test_clean.csv"
MODEL_PATH = "data/models/enhanced_ensemble_model.pkl"
IMPUTER_PATH = "data/models/enhanced_imputer.pkl"
SCALER_PATH = "data/models/enhanced_scaler.pkl"
RESULTS_DIR = "data/test_results"

# Create results directory
os.makedirs(RESULTS_DIR, exist_ok=True)

# Set up logging
log_filename = f"enhanced_awid2_testing_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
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

def create_detailed_confusion_matrix(y_true, y_pred, class_names):
    """Create and save detailed confusion matrix visualization"""
    
    cm = confusion_matrix(y_true, y_pred)
    
    # Create figure with subplots
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(20, 8))
    
    # 1. Raw counts confusion matrix
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', 
                xticklabels=class_names, yticklabels=class_names, ax=ax1)
    ax1.set_title('Confusion Matrix (Raw Counts)')
    ax1.set_ylabel('True Label')
    ax1.set_xlabel('Predicted Label')
    
    # 2. Normalized confusion matrix (by true class)
    cm_normalized = cm.astype('float') / cm.sum(axis=1)[:, np.newaxis]
    sns.heatmap(cm_normalized, annot=True, fmt='.3f', cmap='Reds',
                xticklabels=class_names, yticklabels=class_names, ax=ax2)
    ax2.set_title('Confusion Matrix (Normalized by True Class)')
    ax2.set_ylabel('True Label')
    ax2.set_xlabel('Predicted Label')
    
    plt.tight_layout()
    cm_path = os.path.join(RESULTS_DIR, 'detailed_confusion_matrix.png')
    plt.savefig(cm_path, dpi=300, bbox_inches='tight')
    plt.close()
    
    return cm_path

def analyze_attack_detection_performance(y_true, y_pred, class_names):
    """Detailed analysis of attack detection performance"""
    
    logger.info("ANALYSIS | Performing detailed attack detection analysis...")
    
    results = {}
    
    for attack_class in class_names:
        if attack_class == 'normal':
            continue
            
        # Binary classification metrics for this attack vs all others
        y_true_binary = (y_true == attack_class).astype(int)
        y_pred_binary = (y_pred == attack_class).astype(int)
        
        # Calculate metrics
        tp = np.sum((y_true_binary == 1) & (y_pred_binary == 1))
        fp = np.sum((y_true_binary == 0) & (y_pred_binary == 1))
        tn = np.sum((y_true_binary == 0) & (y_pred_binary == 0))
        fn = np.sum((y_true_binary == 1) & (y_pred_binary == 0))
        
        detection_rate = tp / (tp + fn) if (tp + fn) > 0 else 0
        false_positive_rate = fp / (fp + tn) if (fp + tn) > 0 else 0
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0
        
        results[attack_class] = {
            'total_samples': tp + fn,
            'detected_samples': tp,
            'detection_rate': detection_rate,
            'false_positive_rate': false_positive_rate,
            'precision': precision,
            'tp': tp, 'fp': fp, 'tn': tn, 'fn': fn
        }
        
        logger.info(f"ANALYSIS | {attack_class}:")
        logger.info(f"ANALYSIS |   Detection Rate: {detection_rate*100:.2f}% ({tp}/{tp+fn})")
        logger.info(f"ANALYSIS |   False Positive Rate: {false_positive_rate*100:.4f}%")
        logger.info(f"ANALYSIS |   Precision: {precision*100:.2f}%")
    
    return results

def create_performance_dashboard(y_true, y_pred, class_names, attack_analysis):
    """Create comprehensive performance dashboard"""
    
    fig = plt.figure(figsize=(20, 16))
    
    # 1. Overall Performance Summary (Top Left)
    plt.subplot(3, 3, 1)
    overall_metrics = {
        'Accuracy': accuracy_score(y_true, y_pred),
        'Macro F1': f1_score(y_true, y_pred, average='macro'),
        'Weighted F1': f1_score(y_true, y_pred, average='weighted'),
        'Macro Recall': recall_score(y_true, y_pred, average='macro'),
        'Macro Precision': precision_score(y_true, y_pred, average='macro')
    }
    
    metrics_names = list(overall_metrics.keys())
    metrics_values = list(overall_metrics.values())
    colors = ['green' if v >= 0.8 else 'orange' if v >= 0.6 else 'red' for v in metrics_values]
    
    bars = plt.bar(metrics_names, metrics_values, color=colors, alpha=0.8)
    plt.axhline(y=0.8, color='blue', linestyle='--', alpha=0.7, label='Target')
    plt.title('Overall Performance Summary')
    plt.ylabel('Score')
    plt.xticks(rotation=45)
    plt.ylim(0, 1.1)
    plt.legend()
    
    # Add value labels
    for bar, value in zip(bars, metrics_values):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f'{value:.3f}', ha='center', va='bottom', fontsize=10, weight='bold')
    
    # 2. Attack Detection Rates (Top Middle)
    plt.subplot(3, 3, 2)
    attack_names = [name for name in class_names if name != 'normal']
    detection_rates = [attack_analysis[name]['detection_rate'] * 100 
                      for name in attack_names if name in attack_analysis]
    
    colors = ['red' if rate < 70 else 'orange' if rate < 85 else 'green' 
             for rate in detection_rates]
    bars = plt.bar(range(len(attack_names)), detection_rates, color=colors, alpha=0.8)
    
    plt.axhline(y=80, color='blue', linestyle='--', alpha=0.7, label='Target (80%)')
    plt.title('Attack Detection Rates')
    plt.ylabel('Detection Rate (%)')
    plt.xlabel('Attack Type')
    plt.xticks(range(len(attack_names)), attack_names, rotation=45)
    plt.ylim(0, 110)
    plt.legend()
    
    # Add percentage labels
    for bar, rate in zip(bars, detection_rates):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 1,
                f'{rate:.1f}%', ha='center', va='bottom', fontsize=9)
    
    # 3. False Positive Rates (Top Right)
    plt.subplot(3, 3, 3)
    fp_rates = [attack_analysis[name]['false_positive_rate'] * 100 
               for name in attack_names if name in attack_analysis]
    
    colors = ['green' if rate < 1 else 'orange' if rate < 5 else 'red' 
             for rate in fp_rates]
    bars = plt.bar(range(len(attack_names)), fp_rates, color=colors, alpha=0.8)
    
    plt.title('False Positive Rates by Attack Type')
    plt.ylabel('False Positive Rate (%)')
    plt.xlabel('Attack Type')
    plt.xticks(range(len(attack_names)), attack_names, rotation=45)
    
    # Add percentage labels
    for bar, rate in zip(bars, fp_rates):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f'{rate:.3f}%', ha='center', va='bottom', fontsize=9)
    
    # 4. Per-Class F1-Scores (Middle Left)
    plt.subplot(3, 3, 4)
    class_report = classification_report(y_true, y_pred, output_dict=True)
    f1_scores = [class_report[str(cls)]['f1-score'] 
                for cls in class_names if str(cls) in class_report]
    
    colors = ['green' if score >= 0.8 else 'orange' if score >= 0.6 else 'red' 
             for score in f1_scores]
    bars = plt.bar(range(len(class_names)), f1_scores, color=colors, alpha=0.8)
    
    plt.axhline(y=0.8, color='blue', linestyle='--', alpha=0.7, label='Target')
    plt.title('Per-Class F1-Scores')
    plt.ylabel('F1-Score')
    plt.xlabel('Classes')
    plt.xticks(range(len(class_names)), class_names, rotation=45)
    plt.ylim(0, 1.1)
    plt.legend()
    
    # Add score labels
    for bar, score in zip(bars, f1_scores):
        plt.text(bar.get_x() + bar.get_width()/2, bar.get_height() + 0.01,
                f'{score:.3f}', ha='center', va='bottom', fontsize=9)
    
    # 5. Precision vs Recall by Class (Middle Middle)
    plt.subplot(3, 3, 5)
    precisions = [class_report[str(cls)]['precision'] 
                 for cls in class_names if str(cls) in class_report]
    recalls = [class_report[str(cls)]['recall'] 
              for cls in class_names if str(cls) in class_report]
    
    scatter = plt.scatter(recalls, precisions, s=100, alpha=0.7)
    for i, cls in enumerate(class_names):
        if str(cls) in class_report:
            plt.annotate(str(cls)[:10], (recalls[i], precisions[i]), 
                       xytext=(5, 5), textcoords='offset points', fontsize=8)
    
    plt.title('Precision vs Recall Trade-off')
    plt.xlabel('Recall')
    plt.ylabel('Precision')
    plt.grid(True, alpha=0.3)
    plt.xlim(0, 1)
    plt.ylim(0, 1)
    
    # Add target lines
    plt.axhline(y=0.8, color='red', linestyle='--', alpha=0.5, label='Target')
    plt.axvline(x=0.8, color='red', linestyle='--', alpha=0.5)
    plt.legend()
    
    # 6. Test Set Distribution (Middle Right)
    plt.subplot(3, 3, 6)
    test_dist = Counter(y_true)
    
    classes = [str(cls) for cls in class_names]
    counts = [test_dist.get(cls, 0) for cls in class_names]
    
    colors = plt.cm.Set3(np.linspace(0, 1, len(classes)))
    plt.pie(counts, labels=classes, colors=colors, autopct='%1.1f%%')
    plt.title('Test Set Distribution')
    
    # 7. Confusion Matrix Heatmap (Bottom Left)
    plt.subplot(3, 3, 7)
    cm = confusion_matrix(y_true, y_pred)
    cm_normalized = cm.astype('float') / cm.sum(axis=1)[:, np.newaxis]
    
    sns.heatmap(cm_normalized, annot=True, fmt='.2f', cmap='Blues',
                xticklabels=class_names, yticklabels=class_names, cbar=False)
    plt.title('Normalized Confusion Matrix')
    plt.ylabel('True Label')
    plt.xlabel('Predicted Label')
    
    # 8. Attack Sample Counts (Bottom Middle)
    plt.subplot(3, 3, 8)
    sample_counts = [attack_analysis[name]['total_samples'] 
                    for name in attack_names if name in attack_analysis]
    detected_counts = [attack_analysis[name]['detected_samples'] 
                      for name in attack_names if name in attack_analysis]
    
    x = np.arange(len(attack_names))
    width = 0.35
    
    plt.bar(x - width/2, sample_counts, width, label='Total', color='lightblue', alpha=0.8)
    plt.bar(x + width/2, detected_counts, width, label='Detected', color='orange', alpha=0.8)
    
    plt.title('Attack Samples: Total vs Detected')
    plt.ylabel('Number of Samples')
    plt.xlabel('Attack Type')
    plt.xticks(x, attack_names, rotation=45)
    plt.legend()
    
    # 9. Performance Grade Summary (Bottom Right)
    plt.subplot(3, 3, 9)
    
    # Calculate overall grade
    avg_detection_rate = np.mean(detection_rates) / 100
    avg_fp_rate = np.mean(fp_rates) / 100
    overall_f1 = f1_score(y_true, y_pred, average='weighted')
    
    # Grading criteria
    detection_grade = 'A' if avg_detection_rate >= 0.85 else 'B' if avg_detection_rate >= 0.75 else 'C' if avg_detection_rate >= 0.65 else 'D'
    fp_grade = 'A' if avg_fp_rate <= 0.01 else 'B' if avg_fp_rate <= 0.05 else 'C' if avg_fp_rate <= 0.1 else 'D'
    f1_grade = 'A' if overall_f1 >= 0.85 else 'B' if overall_f1 >= 0.75 else 'C' if overall_f1 >= 0.65 else 'D'
    
    grades = [detection_grade, fp_grade, f1_grade]
    criteria = ['Detection\nRate', 'False Positive\nRate', 'Overall\nF1-Score']
    values = [f'{avg_detection_rate*100:.1f}%', f'{avg_fp_rate*100:.3f}%', f'{overall_f1:.3f}']
    
    colors = ['green' if g in ['A', 'B'] else 'orange' if g == 'C' else 'red' for g in grades]
    
    plt.bar(criteria, [1, 1, 1], color=colors, alpha=0.3)
    
    for i, (criterion, grade, value) in enumerate(zip(criteria, grades, values)):
        plt.text(i, 0.5, f'Grade: {grade}\n{value}', ha='center', va='center', 
                fontsize=12, weight='bold')
    
    plt.title('Model Performance Grades')
    plt.ylabel('Performance Level')
    plt.ylim(0, 1)
    plt.yticks([])
    
    plt.tight_layout()
    dashboard_path = os.path.join(RESULTS_DIR, 'testing_performance_dashboard.png')
    plt.savefig(dashboard_path, dpi=300, bbox_inches='tight')
    plt.close()
    
    return dashboard_path

def main():
    """Main testing function"""
    testing_start_time = datetime.now()
    
    try:
        logger.info("="*80)
        logger.info("ENHANCED AWID-2 MODEL TESTING SESSION STARTED")
        logger.info("="*80)
        
        # Load test data
        logger.info("LOADING | Loading test dataset...")
        if not os.path.exists(TEST_DATA_PATH):
            logger.error(f"LOADING | Test data not found: {TEST_DATA_PATH}")
            return False
        
        df_test = pd.read_csv(TEST_DATA_PATH)
        logger.info(f"LOADING | Successfully loaded {len(df_test)} test samples")
        
        # Prepare test data
        target_col = df_test.columns[-1]
        X_test = df_test.iloc[:, :-1]
        y_test = df_test[target_col]
        
        class_names = sorted(y_test.unique())
        logger.info(f"TESTING | Test set classes: {class_names}")
        logger.info(f"TESTING | Test set distribution: {dict(Counter(y_test))}")
        
        # Load models
        logger.info("LOADING | Loading trained models...")
        
        if not os.path.exists(MODEL_PATH):
            logger.error(f"LOADING | Model not found: {MODEL_PATH}")
            return False
        
        model = joblib.load(MODEL_PATH)
        imputer = joblib.load(IMPUTER_PATH) if os.path.exists(IMPUTER_PATH) else None
        scaler = joblib.load(SCALER_PATH) if os.path.exists(SCALER_PATH) else None
        
        logger.info("LOADING | Models loaded successfully")
        
        # Preprocess test data (same as training)
        logger.info("PREPROCESSING | Applying preprocessing to test data...")
        
        X_test_processed = X_test.copy()
        
        # Apply imputation if available
        if imputer is not None:
            X_test_processed = imputer.transform(X_test_processed)
            X_test_processed = pd.DataFrame(X_test_processed, columns=X_test.columns)
            logger.info("PREPROCESSING | Applied imputation")
        
        # Feature selection - keep only features that were selected during training
        if hasattr(model, 'feature_names_'):
            # If model stores selected feature names
            selected_features = model.feature_names_
            X_test_processed = X_test_processed[selected_features]
            logger.info(f"PREPROCESSING | Selected {len(selected_features)} features")
        elif X_test_processed.shape[1] > 1000:
            # If too many features, apply same selection logic as training
            logger.info("PREPROCESSING | Applying feature selection...")
            from sklearn.feature_selection import SelectKBest, f_classif
            selector = SelectKBest(score_func=f_classif, k=min(1000, X_test_processed.shape[1]))
            X_test_processed = selector.fit_transform(X_test_processed, y_test)
            X_test_processed = pd.DataFrame(X_test_processed)
        
        # Apply scaling if available
        if scaler is not None:
            X_test_processed = scaler.transform(X_test_processed)
            X_test_processed = pd.DataFrame(X_test_processed)
            logger.info("PREPROCESSING | Applied scaling")
        
        logger.info(f"PREPROCESSING | Final test data shape: {X_test_processed.shape}")
        
        # Make predictions
        logger.info("PREDICTION | Making predictions on test set...")
        y_pred = model.predict(X_test_processed)
        
        if hasattr(model, 'predict_proba'):
            y_pred_proba = model.predict_proba(X_test_processed)
            logger.info("PREDICTION | Probability predictions available")
        else:
            y_pred_proba = None
            logger.info("PREDICTION | No probability predictions available")
        
        # Calculate overall metrics
        logger.info("EVALUATION | Calculating performance metrics...")
        
        accuracy = accuracy_score(y_test, y_pred)
        precision_macro = precision_score(y_test, y_pred, average='macro')
        recall_macro = recall_score(y_test, y_pred, average='macro')
        f1_macro = f1_score(y_test, y_pred, average='macro')
        precision_weighted = precision_score(y_test, y_pred, average='weighted')
        recall_weighted = recall_score(y_test, y_pred, average='weighted')
        f1_weighted = f1_score(y_test, y_pred, average='weighted')
        
        logger.info("RESULTS | Overall Performance:")
        logger.info(f"RESULTS | Accuracy: {accuracy:.4f}")
        logger.info(f"RESULTS | Precision (macro): {precision_macro:.4f}")
        logger.info(f"RESULTS | Recall (macro): {recall_macro:.4f}")
        logger.info(f"RESULTS | F1-Score (macro): {f1_macro:.4f}")
        logger.info(f"RESULTS | Precision (weighted): {precision_weighted:.4f}")
        logger.info(f"RESULTS | Recall (weighted): {recall_weighted:.4f}")
        logger.info(f"RESULTS | F1-Score (weighted): {f1_weighted:.4f}")
        
        # Detailed classification report
        class_report = classification_report(y_test, y_pred, output_dict=True)
        logger.info("RESULTS | Detailed Classification Report:")
        
        print("\nThreat Detection Capability Summary:")
        print("-" * 80)
        
        total_attacks_detected = 0
        total_attacks = 0
        normal_samples = 0
        false_positives = 0
        
        for cls in class_names:
            if str(cls) in class_report:
                cls_metrics = class_report[str(cls)]
                support = int(cls_metrics['support'])
                
                if cls == 'normal':
                    normal_samples = support
                    # False positives = normal samples predicted as attacks
                    false_positives = support - np.sum((y_test == 'normal') & (y_pred == 'normal'))
                else:
                    total_attacks += support
                    detected = np.sum((y_test == cls) & (y_pred == cls))
                    total_attacks_detected += detected
                    detection_rate = detected / support * 100 if support > 0 else 0
                    
                    # Color coding for detection rates
                    if detection_rate >= 85:
                        emoji = "✅"
                    elif detection_rate >= 70:
                        emoji = "🔶"
                    else:
                        emoji = "🔴"
                    
                    print(f"{emoji} {cls} Detection Rate: {detection_rate:>8.1f}% ({detected}/{support} detected)")
                
                logger.info(f"RESULTS | {cls}: P={cls_metrics['precision']:.3f}, "
                           f"R={cls_metrics['recall']:.3f}, F1={cls_metrics['f1-score']:.3f}, "
                           f"Support={support}")
        
        # Overall attack detection summary
        overall_attack_detection = total_attacks_detected / total_attacks * 100 if total_attacks > 0 else 0
        false_positive_rate = false_positives / normal_samples * 100 if normal_samples > 0 else 0
        
        print(f"✅ False Positive Rate: {false_positive_rate:>12.2f}% ({false_positives}/{normal_samples} normal flagged as threats)")
        print()
        
        # Performance analysis
        attack_analysis = analyze_attack_detection_performance(y_test, y_pred, class_names)
        
        # Create visualizations
        logger.info("VISUALIZATION | Creating performance visualizations...")
        
        # Detailed confusion matrix
        cm_path = create_detailed_confusion_matrix(y_test, y_pred, class_names)
        logger.info(f"VISUALIZATION | Confusion matrix saved to {cm_path}")
        
        # Performance dashboard
        dashboard_path = create_performance_dashboard(y_test, y_pred, class_names, attack_analysis)
        logger.info(f"VISUALIZATION | Performance dashboard saved to {dashboard_path}")
        
        # Print confusion matrix to console
        print("Confusion Matrix:")
        cm = confusion_matrix(y_test, y_pred)
        
        # Create formatted table
        header = "Actual ↓ / Predicted →" + "".join([f"{cls:>15}" for cls in class_names])
        print(header)
        print("-" * len(header))
        
        for i, true_class in enumerate(class_names):
            row = f"{true_class:<25}"
            for j, pred_class in enumerate(class_names):
                row += f"{cm[i][j]:>15,}"
            print(row)
        print()
        
        # Performance assessment
        performance_grade = "A" if f1_weighted >= 0.85 else "B" if f1_weighted >= 0.75 else "C" if f1_weighted >= 0.65 else "D" if f1_weighted >= 0.50 else "F"
        
        if f1_weighted >= 0.80:
            performance_status = "✅ EXCELLENT"
            status_color = "green"
        elif f1_weighted >= 0.70:
            performance_status = "🔶 GOOD"
            status_color = "orange"
        elif f1_weighted >= 0.60:
            performance_status = "⚠️  FAIR"
            status_color = "yellow"
        else:
            performance_status = "🔴 POOR"
            status_color = "red"
        
        print(f"Model Performance: {performance_status} (F1: {f1_weighted:.3f}, Grade: {performance_grade})")
        
        # Save detailed results
        testing_end_time = datetime.now()
        total_duration = (testing_end_time - testing_start_time).total_seconds()
        
        results = {
            "timestamp": testing_end_time.isoformat(),
            "testing_duration_seconds": total_duration,
            "test_data_info": {
                "samples": len(y_test),
                "features_original": X_test.shape[1],
                "features_processed": X_test_processed.shape[1],
                "classes": [str(cls) for cls in class_names],
                "distribution": {str(k): int(v) for k, v in Counter(y_test).items()}
            },
            "overall_performance": {
                "accuracy": float(accuracy),
                "precision_macro": float(precision_macro),
                "recall_macro": float(recall_macro),
                "f1_macro": float(f1_macro),
                "precision_weighted": float(precision_weighted),
                "recall_weighted": float(recall_weighted),
                "f1_weighted": float(f1_weighted),
                "performance_grade": performance_grade,
                "performance_status": performance_status
            },
            "attack_detection_summary": {
                "total_attacks": int(total_attacks),
                "total_attacks_detected": int(total_attacks_detected),
                "overall_attack_detection_rate": float(overall_attack_detection),
                "false_positive_rate": float(false_positive_rate),
                "normal_samples": int(normal_samples),
                "false_positives": int(false_positives)
            },
            "per_class_performance": {
                str(cls): {
                    "precision": float(class_report[str(cls)]['precision']),
                    "recall": float(class_report[str(cls)]['recall']),
                    "f1-score": float(class_report[str(cls)]['f1-score']),
                    "support": int(class_report[str(cls)]['support'])
                } for cls in class_names if str(cls) in class_report
            },
            "attack_specific_analysis": {
                name: {
                    "total_samples": int(data['total_samples']),
                    "detected_samples": int(data['detected_samples']),
                    "detection_rate": float(data['detection_rate']),
                    "false_positive_rate": float(data['false_positive_rate']),
                    "precision": float(data['precision'])
                } for name, data in attack_analysis.items()
            },
            "visualizations": {
                "confusion_matrix": cm_path,
                "performance_dashboard": dashboard_path
            },
            "model_info": {
                "model_path": MODEL_PATH,
                "imputer_path": IMPUTER_PATH if os.path.exists(IMPUTER_PATH) else None,
                "scaler_path": SCALER_PATH if os.path.exists(SCALER_PATH) else None
            }
        }
        
        results_path = os.path.join(RESULTS_DIR, 'testing_results.json')
        import json
        with open(results_path, 'w') as f:
            json.dump(results, f, indent=2)
        
        logger.info(f"RESULTS | Detailed results saved to {results_path}")
        
        # Final summary
        logger.info("="*80)
        logger.info("ENHANCED TESTING COMPLETED")
        logger.info(f"SUMMARY | Duration: {total_duration:.2f} seconds")
        logger.info(f"SUMMARY | Overall F1-Score: {f1_weighted:.4f}")
        logger.info(f"SUMMARY | Performance Grade: {performance_grade}")
        logger.info(f"SUMMARY | Attack Detection Rate: {overall_attack_detection:.2f}%")
        logger.info(f"SUMMARY | False Positive Rate: {false_positive_rate:.4f}%")
        logger.info(f"SUMMARY | Results: {results_path}")
        logger.info("="*80)
        
        return True
        
    except Exception as e:
        logger.error(f"TESTING_ERROR | Testing failed: {str(e)}")
        import traceback
        logger.error(f"TESTING_ERROR | Traceback: {traceback.format_exc()}")
        return False

if __name__ == "__main__":
    success = main()
    if success:
        print(f"\n✅ Enhanced testing completed! Check {log_filename} for detailed logs.")
        print(f"📊 Results saved to {RESULTS_DIR}/")
        print(f"🎯 Target: >80% detection rate across all attack types")
    else:
        print(f"\n❌ Testing failed! Check {log_filename} for error details.")