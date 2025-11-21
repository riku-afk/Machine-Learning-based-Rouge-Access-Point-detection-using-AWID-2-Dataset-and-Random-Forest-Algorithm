#!/usr/bin/env python3
"""
Improved AWID Trainer for Rogue AP Detection
Addresses data leakage, proper validation, and feature importance
"""

import pandas as pd
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import (
    train_test_split, cross_val_score, StratifiedKFold,
    GridSearchCV
)
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_score, recall_score, f1_score, roc_auc_score,
    roc_curve, precision_recall_curve
)
from sklearn.inspection import permutation_importance
import pickle
import os
import json
import logging
from datetime import datetime
import matplotlib.pyplot as plt
import seaborn as sns

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('data/logs/improved_training.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class ImprovedRogueAPTrainer:
    """Improved Rogue AP Detection Trainer with proper validation"""
    
    def __init__(self, processed_data_path='data/processed/awid_processed_improved.csv'):
        self.processed_data_path = processed_data_path
        self.models = {}
        self.scaler = StandardScaler()
        self.best_params = {}
        self.feature_importance = {}
        
        # Ensure directories exist
        os.makedirs('data/models', exist_ok=True)
        os.makedirs('data/visualizations', exist_ok=True)
        os.makedirs('data/logs', exist_ok=True)
    
    def load_data(self):
        """Load the processed dataset"""
        logger.info("=" * 60)
        logger.info("LOADING PROCESSED DATASET")
        logger.info("=" * 60)
        
        if not os.path.exists(self.processed_data_path):
            # Fallback to old processed file
            alt_path = 'data/processed/awid_processed_rogue_ap.csv'
            if os.path.exists(alt_path):
                logger.warning(f"Using fallback dataset: {alt_path}")
                self.processed_data_path = alt_path
            else:
                raise FileNotFoundError("No processed dataset found!")
        
        df = pd.read_csv(self.processed_data_path)
        logger.info(f"Dataset shape: {df.shape}")
        
        # Check for target column
        if 'is_rogue' not in df.columns:
            raise ValueError("Target column 'is_rogue' not found!")
        
        # Display class distribution
        class_dist = df['is_rogue'].value_counts()
        logger.info("Class Distribution:")
        logger.info(f"  Normal (0): {class_dist.get(0, 0):,} ({class_dist.get(0, 0)/len(df)*100:.1f}%)")
        logger.info(f"  Rogue/Attack (1): {class_dist.get(1, 0):,} ({class_dist.get(1, 0)/len(df)*100:.1f}%)")
        
        # Check for class imbalance
        imbalance_ratio = class_dist.max() / class_dist.min()
        if imbalance_ratio > 3:
            logger.warning(f"Class imbalance detected! Ratio: {imbalance_ratio:.2f}:1")
            logger.info("Will use class_weight='balanced' in models")
        
        return df
    
    def prepare_data(self, df):
        """Prepare features and target"""
        logger.info("PREPARING DATA")
        logger.info("-" * 40)
        
        # Separate features and target
        feature_cols = [col for col in df.columns if col != 'is_rogue']
        X = df[feature_cols].values
        y = df['is_rogue'].values
        
        # Handle any remaining NaN values
        X = np.nan_to_num(X, nan=0, posinf=0, neginf=0)
        
        logger.info(f"Features: {X.shape[1]}")
        logger.info(f"Samples: {X.shape[0]:,}")
        
        return X, y, feature_cols
    
    def hyperparameter_tuning(self, X_train, y_train):
        """Perform hyperparameter tuning using GridSearchCV"""
        logger.info("HYPERPARAMETER TUNING")
        logger.info("-" * 40)
        
        # Decision Tree parameters
        dt_params = {
            'max_depth': [10, 15, 20, 25],
            'min_samples_split': [5, 10, 20],
            'min_samples_leaf': [2, 5, 10],
            'criterion': ['gini', 'entropy']
        }
        
        # Random Forest parameters
        rf_params = {
            'n_estimators': [50, 100, 150],
            'max_depth': [10, 15, 20],
            'min_samples_split': [5, 10],
            'min_samples_leaf': [2, 5]
        }
        
        # Use StratifiedKFold for cross-validation
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        
        # Tune Decision Tree
        logger.info("Tuning Decision Tree...")
        dt_model = DecisionTreeClassifier(random_state=42, class_weight='balanced')
        dt_grid = GridSearchCV(dt_model, dt_params, cv=cv, scoring='f1', n_jobs=-1, verbose=1)
        dt_grid.fit(X_train, y_train)
        
        self.best_params['decision_tree'] = dt_grid.best_params_
        logger.info(f"Best DT params: {dt_grid.best_params_}")
        logger.info(f"Best DT CV score: {dt_grid.best_score_:.4f}")
        
        # Tune Random Forest
        logger.info("Tuning Random Forest...")
        rf_model = RandomForestClassifier(random_state=42, class_weight='balanced', n_jobs=-1)
        rf_grid = GridSearchCV(rf_model, rf_params, cv=cv, scoring='f1', n_jobs=-1, verbose=1)
        rf_grid.fit(X_train, y_train)
        
        self.best_params['random_forest'] = rf_grid.best_params_
        logger.info(f"Best RF params: {rf_grid.best_params_}")
        logger.info(f"Best RF CV score: {rf_grid.best_score_:.4f}")
        
        return dt_grid.best_estimator_, rf_grid.best_estimator_
    
    def train_models(self, X, y, feature_cols):
        """Train and evaluate models with proper validation"""
        logger.info("=" * 50)
        logger.info("MODEL TRAINING & EVALUATION")
        logger.info("=" * 50)
        
        # Split data (60% train, 20% validation, 20% test)
        X_temp, X_test, y_temp, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        X_train, X_val, y_train, y_val = train_test_split(
            X_temp, y_temp, test_size=0.25, random_state=42, stratify=y_temp
        )
        
        logger.info(f"Train set: {len(X_train):,} samples")
        logger.info(f"Validation set: {len(X_val):,} samples")
        logger.info(f"Test set: {len(X_test):,} samples")
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_val_scaled = self.scaler.transform(X_val)
        X_test_scaled = self.scaler.transform(X_test)
        
        # Hyperparameter tuning
        dt_best, rf_best = self.hyperparameter_tuning(X_train_scaled, y_train)
        
        # Train final models
        logger.info("Training final models...")
        
        # Decision Tree
        dt_model = dt_best
        dt_model.fit(X_train_scaled, y_train)
        self.models['decision_tree'] = dt_model
        
        # Random Forest
        rf_model = rf_best
        rf_model.fit(X_train_scaled, y_train)
        self.models['random_forest'] = rf_model
        
        # Evaluate on validation set
        logger.info("\nVALIDATION SET PERFORMANCE:")
        logger.info("-" * 40)
        
        results = {}
        
        for name, model in self.models.items():
            y_pred = model.predict(X_val_scaled)
            y_prob = model.predict_proba(X_val_scaled)[:, 1]
            
            results[name] = {
                'validation': {
                    'accuracy': accuracy_score(y_val, y_pred),
                    'precision': precision_score(y_val, y_pred),
                    'recall': recall_score(y_val, y_pred),
                    'f1_score': f1_score(y_val, y_pred),
                    'roc_auc': roc_auc_score(y_val, y_prob)
                }
            }
            
            logger.info(f"\n{name.upper()}:")
            for metric, value in results[name]['validation'].items():
                logger.info(f"  {metric}: {value:.4f}")
        
        # Final evaluation on test set
        logger.info("\nTEST SET PERFORMANCE (Final):")
        logger.info("-" * 40)
        
        for name, model in self.models.items():
            y_pred = model.predict(X_test_scaled)
            y_prob = model.predict_proba(X_test_scaled)[:, 1]
            
            results[name]['test'] = {
                'accuracy': accuracy_score(y_test, y_pred),
                'precision': precision_score(y_test, y_pred),
                'recall': recall_score(y_test, y_pred),
                'f1_score': f1_score(y_test, y_pred),
                'roc_auc': roc_auc_score(y_test, y_prob)
            }
            
            logger.info(f"\n{name.upper()}:")
            for metric, value in results[name]['test'].items():
                logger.info(f"  {metric}: {value:.4f}")
            
            # Confusion Matrix
            cm = confusion_matrix(y_test, y_pred)
            logger.info(f"Confusion Matrix:")
            logger.info(f"  TN: {cm[0,0]:,}  FP: {cm[0,1]:,}")
            logger.info(f"  FN: {cm[1,0]:,}  TP: {cm[1,1]:,}")
            
            # Feature Importance
            if hasattr(model, 'feature_importances_'):
                importances = model.feature_importances_
                indices = np.argsort(importances)[::-1][:10]
                
                logger.info(f"Top 10 Important Features:")
                for i, idx in enumerate(indices, 1):
                    logger.info(f"  {i}. {feature_cols[idx]}: {importances[idx]:.4f}")
                
                self.feature_importance[name] = {
                    feature_cols[idx]: float(importances[idx]) 
                    for idx in indices[:20]
                }
        
        # Cross-validation for robustness check
        logger.info("\nCROSS-VALIDATION (5-fold):")
        logger.info("-" * 40)
        
        cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
        
        for name, model in self.models.items():
            cv_scores = cross_val_score(model, X_train_scaled, y_train, cv=cv, scoring='f1')
            logger.info(f"{name}: {cv_scores.mean():.4f} (+/- {cv_scores.std() * 2:.4f})")
            results[name]['cv_f1_mean'] = float(cv_scores.mean())
            results[name]['cv_f1_std'] = float(cv_scores.std())
        
        return results, X_test_scaled, y_test
    
    def plot_performance(self, X_test, y_test):
        """Generate performance visualization plots"""
        logger.info("Generating performance plots...")
        
        fig, axes = plt.subplots(2, 2, figsize=(12, 10))
        
        for idx, (name, model) in enumerate(self.models.items()):
            y_prob = model.predict_proba(X_test)[:, 1]
            
            # ROC Curve
            fpr, tpr, _ = roc_curve(y_test, y_prob)
            auc = roc_auc_score(y_test, y_prob)
            
            ax = axes[0, idx]
            ax.plot(fpr, tpr, label=f'AUC = {auc:.3f}')
            ax.plot([0, 1], [0, 1], 'k--')
            ax.set_xlabel('False Positive Rate')
            ax.set_ylabel('True Positive Rate')
            ax.set_title(f'{name} - ROC Curve')
            ax.legend()
            
            # Precision-Recall Curve
            precision, recall, _ = precision_recall_curve(y_test, y_prob)
            
            ax = axes[1, idx]
            ax.plot(recall, precision)
            ax.set_xlabel('Recall')
            ax.set_ylabel('Precision')
            ax.set_title(f'{name} - Precision-Recall Curve')
        
        plt.tight_layout()
        plt.savefig('data/visualizations/model_performance.png', dpi=100)
        logger.info("Performance plots saved to: data/visualizations/model_performance.png")
    
    def save_models(self, results):
        """Save trained models and metadata"""
        logger.info("SAVING MODELS")
        logger.info("-" * 30)
        
        # Save models
        for name, model in self.models.items():
            model_path = f'data/models/{name}_improved.pkl'
            with open(model_path, 'wb') as f:
                pickle.dump(model, f)
            logger.info(f"Saved: {model_path}")
        
        # Save scaler
        with open('data/models/scaler_improved.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        
        # Save metadata
        metadata = {
            'training_date': datetime.now().isoformat(),
            'dataset': self.processed_data_path,
            'best_parameters': self.best_params,
            'model_results': results,
            'feature_importance': self.feature_importance
        }
        
        with open('data/models/training_metadata_improved.json', 'w') as f:
            json.dump(metadata, f, indent=2)
        
        logger.info("All models and metadata saved!")
    
    def train(self):
        """Main training pipeline"""
        start_time = datetime.now()
        
        logger.info("=" * 60)
        logger.info("IMPROVED ROGUE AP DETECTION TRAINING")
        logger.info("=" * 60)
        
        try:
            # Load data
            df = self.load_data()
            
            # Prepare features
            X, y, feature_cols = self.prepare_data(df)
            
            # Train and evaluate
            results, X_test, y_test = self.train_models(X, y, feature_cols)
            
            # Generate plots
            self.plot_performance(X_test, y_test)
            
            # Save everything
            self.save_models(results)
            
            # Summary
            duration = datetime.now() - start_time
            
            logger.info("=" * 60)
            logger.info("TRAINING COMPLETED SUCCESSFULLY!")
            logger.info("=" * 60)
            logger.info(f"Duration: {duration}")
            logger.info(f"Best Decision Tree F1: {results['decision_tree']['test']['f1_score']:.4f}")
            logger.info(f"Best Random Forest F1: {results['random_forest']['test']['f1_score']:.4f}")
            logger.info("=" * 60)
            
            return results
            
        except Exception as e:
            logger.error(f"Training failed: {str(e)}")
            raise

def main():
    """Main execution"""
    print("\nIMPROVED ROGUE AP DETECTION TRAINING")
    print("=" * 50)
    
    trainer = ImprovedRogueAPTrainer()
    
    try:
        results = trainer.train()
        
        print("\n✅ TRAINING SUCCESSFUL!")
        print("\nFINAL TEST RESULTS:")
        
        for model_name in ['decision_tree', 'random_forest']:
            print(f"\n{model_name.upper()}:")
            test_results = results[model_name]['test']
            print(f"  Accuracy:  {test_results['accuracy']:.4f}")
            print(f"  Precision: {test_results['precision']:.4f}")
            print(f"  Recall:    {test_results['recall']:.4f}")
            print(f"  F1-Score:  {test_results['f1_score']:.4f}")
            print(f"  ROC-AUC:   {test_results['roc_auc']:.4f}")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Training failed: {str(e)}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)