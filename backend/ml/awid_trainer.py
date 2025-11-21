#!/usr/bin/env python3
"""
Fixed AWID Trainer for Rogue AP Detection
Uses processed AWID dataset with Decision Tree focus
"""

import pandas as pd
import numpy as np
from sklearn.tree import DecisionTreeClassifier
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import (
    classification_report, confusion_matrix, accuracy_score,
    precision_score, recall_score, f1_score
)
import pickle
import os
import json
import logging
from datetime import datetime

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('data/logs/awid_training.log', encoding='utf-8'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)

class RogueAPTrainer:
    """Rogue AP Detection Trainer using processed AWID dataset"""
    
    def __init__(self, processed_data_path='data/processed/awid_processed_rogue_ap.csv'):
        self.processed_data_path = processed_data_path
        self.models = {}
        self.scaler = StandardScaler()
        
        # Ensure directories exist
        os.makedirs('data/models', exist_ok=True)
        os.makedirs('data/processed', exist_ok=True)
        os.makedirs('data/logs', exist_ok=True)
    
    def load_processed_data(self):
        """Load the pre-processed AWID dataset"""
        logger.info("=" * 60)
        logger.info("LOADING PROCESSED AWID DATASET")
        logger.info("=" * 60)
        
        if not os.path.exists(self.processed_data_path):
            logger.error(f"Processed dataset not found: {self.processed_data_path}")
            logger.info("Please run the AWID processor first to create the dataset.")
            raise FileNotFoundError(f"Dataset not found: {self.processed_data_path}")
        
        logger.info(f"Loading from: {self.processed_data_path}")
        
        try:
            df = pd.read_csv(self.processed_data_path)
            
            logger.info(f"Dataset loaded successfully!")
            logger.info(f"Shape: {df.shape[0]:,} rows, {df.shape[1]} columns")
            logger.info(f"Columns: {list(df.columns)}")
            
            # Check target column
            if 'is_rogue' not in df.columns:
                logger.error("Target column 'is_rogue' not found!")
                raise ValueError("Target column 'is_rogue' missing from dataset")
            
            # Show class distribution
            class_counts = df['is_rogue'].value_counts()
            logger.info("CLASS DISTRIBUTION:")
            for class_val, count in class_counts.items():
                class_name = "Normal" if class_val == 0 else "Rogue AP"
                percentage = (count / len(df)) * 100
                logger.info(f"  {class_name} ({class_val}): {count:,} samples ({percentage:.1f}%)")
            
            return df
            
        except Exception as e:
            logger.error(f"Failed to load dataset: {str(e)}")
            raise
    
    def prepare_features(self, df):
        """Prepare features for training"""
        logger.info("PREPARING FEATURES")
        logger.info("-" * 40)
        
        # Separate features and target
        feature_cols = [col for col in df.columns if col != 'is_rogue']
        X = df[feature_cols].copy()
        y = df['is_rogue'].copy()
        
        logger.info(f"Features: {X.shape[1]} columns")
        logger.info(f"Samples: {X.shape[0]:,}")
        
        # Handle missing values
        X = X.fillna(0)
        
        # Convert to numeric
        for col in X.columns:
            X[col] = pd.to_numeric(X[col], errors='coerce').fillna(0)
        
        logger.info("Feature preparation complete")
        return X.values, y.values, feature_cols
    
    def train_models(self, X, y):
        """Train Decision Tree and Random Forest models"""
        logger.info("TRAINING MODELS")
        logger.info("=" * 50)
        
        # Check classes
        unique_classes = np.unique(y)
        logger.info(f"Classes: {unique_classes}")
        
        if len(unique_classes) < 2:
            raise ValueError("Need at least 2 classes for training!")
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y, test_size=0.2, random_state=42, stratify=y
        )
        
        logger.info(f"Training set: {len(X_train):,} samples")
        logger.info(f"Test set: {len(X_test):,} samples")
        
        # Scale features
        X_train_scaled = self.scaler.fit_transform(X_train)
        X_test_scaled = self.scaler.transform(X_test)
        
        results = {}
        
        # 1. DECISION TREE (Primary focus)
        logger.info("Training Decision Tree...")
        dt_model = DecisionTreeClassifier(
            max_depth=20,
            min_samples_split=10,
            min_samples_leaf=5,
            random_state=42,
            class_weight='balanced'
        )
        dt_model.fit(X_train_scaled, y_train)
        self.models['decision_tree'] = dt_model
        
        # Evaluate Decision Tree
        dt_pred = dt_model.predict(X_test_scaled)
        
        results['decision_tree'] = {
            'accuracy': accuracy_score(y_test, dt_pred),
            'precision': precision_score(y_test, dt_pred, zero_division=0),
            'recall': recall_score(y_test, dt_pred, zero_division=0),
            'f1_score': f1_score(y_test, dt_pred, zero_division=0)
        }
        
        # 2. RANDOM FOREST (Secondary)
        logger.info("Training Random Forest...")
        rf_model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            random_state=42,
            n_jobs=-1,
            class_weight='balanced'
        )
        rf_model.fit(X_train_scaled, y_train)
        self.models['random_forest'] = rf_model
        
        # Evaluate Random Forest
        rf_pred = rf_model.predict(X_test_scaled)
        
        results['random_forest'] = {
            'accuracy': accuracy_score(y_test, rf_pred),
            'precision': precision_score(y_test, rf_pred, zero_division=0),
            'recall': recall_score(y_test, rf_pred, zero_division=0),
            'f1_score': f1_score(y_test, rf_pred, zero_division=0)
        }
        
        # Log results
        logger.info("=" * 50)
        logger.info("MODEL PERFORMANCE RESULTS")
        logger.info("=" * 50)
        
        logger.info("DECISION TREE:")
        dt_results = results['decision_tree']
        logger.info(f"  Accuracy:  {dt_results['accuracy']:.4f}")
        logger.info(f"  Precision: {dt_results['precision']:.4f}")
        logger.info(f"  Recall:    {dt_results['recall']:.4f}")
        logger.info(f"  F1-Score:  {dt_results['f1_score']:.4f}")
        
        logger.info("RANDOM FOREST:")
        rf_results = results['random_forest']
        logger.info(f"  Accuracy:  {rf_results['accuracy']:.4f}")
        logger.info(f"  Precision: {rf_results['precision']:.4f}")
        logger.info(f"  Recall:    {rf_results['recall']:.4f}")
        logger.info(f"  F1-Score:  {rf_results['f1_score']:.4f}")
        
        # Confusion Matrix
        logger.info("DECISION TREE CONFUSION MATRIX:")
        dt_cm = confusion_matrix(y_test, dt_pred)
        logger.info(f"{dt_cm}")
        
        logger.info("RANDOM FOREST CONFUSION MATRIX:")
        rf_cm = confusion_matrix(y_test, rf_pred)
        logger.info(f"{rf_cm}")
        
        # Classification Reports
        logger.info("DECISION TREE CLASSIFICATION REPORT:")
        logger.info(f"\n{classification_report(y_test, dt_pred)}")
        
        return results
    
    def save_models(self):
        """Save trained models"""
        logger.info("SAVING MODELS")
        logger.info("-" * 30)
        
        # Save models
        for name, model in self.models.items():
            model_path = f'data/models/{name}.pkl'
            with open(model_path, 'wb') as f:
                pickle.dump(model, f)
            logger.info(f"Saved: {model_path}")
        
        # Save scaler
        with open('data/models/scaler.pkl', 'wb') as f:
            pickle.dump(self.scaler, f)
        logger.info("Saved: data/models/scaler.pkl")
        
        logger.info("All models saved successfully!")
    
    def train(self):
        """Main training pipeline"""
        start_time = datetime.now()
        
        logger.info("STARTING ROGUE AP DETECTION TRAINING")
        logger.info("Focus: Decision Tree with F1 Score")
        logger.info("=" * 60)
        
        try:
            # Step 1: Load data
            df = self.load_processed_data()
            
            # Step 2: Prepare features
            X, y, feature_cols = self.prepare_features(df)
            
            # Step 3: Train models
            results = self.train_models(X, y)
            
            # Step 4: Save models
            self.save_models()
            
            # Summary
            training_duration = datetime.now() - start_time
            
            training_summary = {
                'training_date': start_time.isoformat(),
                'training_duration': str(training_duration),
                'total_samples': len(df),
                'features_used': len(feature_cols),
                'model_results': results
            }
            
            with open('data/models/model_metrics.json', 'w') as f:
                json.dump(training_summary, f, indent=2)
            
            logger.info("=" * 60)
            logger.info("TRAINING COMPLETED SUCCESSFULLY!")
            logger.info("=" * 60)
            logger.info(f"Duration: {training_duration}")
            logger.info(f"Samples used: {len(df):,}")
            logger.info(f"Features: {len(feature_cols)}")
            logger.info(f"Decision Tree F1-Score: {results['decision_tree']['f1_score']:.4f}")
            logger.info(f"Random Forest F1-Score: {results['random_forest']['f1_score']:.4f}")
            logger.info("Models saved to: data/models/")
            logger.info("=" * 60)
            
            return training_summary
            
        except Exception as e:
            logger.error(f"TRAINING FAILED: {str(e)}")
            raise

def main():
    """Main execution"""
    print("ROGUE AP DETECTION TRAINING")
    print("Using processed AWID dataset")
    print("Focus: Decision Tree Algorithm")
    print("=" * 50)
    
    # Check if processed dataset exists
    processed_path = 'data/processed/awid_processed_rogue_ap.csv'
    if not os.path.exists(processed_path):
        print(f"ERROR: Processed dataset not found at {processed_path}")
        print("Please run the AWID processor first.")
        return False
    
    trainer = RogueAPTrainer(processed_path)
    
    try:
        results = trainer.train()
        
        print("\nTRAINING SUCCESSFUL!")
        print("FINAL RESULTS:")
        
        dt_results = results['model_results']['decision_tree']
        rf_results = results['model_results']['random_forest']
        
        print(f"Decision Tree Accuracy: {dt_results['accuracy']:.4f}")
        print(f"Decision Tree F1-Score: {dt_results['f1_score']:.4f}")
        print(f"Random Forest Accuracy: {rf_results['accuracy']:.4f}")
        print(f"Random Forest F1-Score: {rf_results['f1_score']:.4f}")
        print(f"Training Duration: {results['training_duration']}")
        print("Models saved to: data/models/")
        
        return True
        
    except Exception as e:
        print(f"TRAINING FAILED: {str(e)}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)