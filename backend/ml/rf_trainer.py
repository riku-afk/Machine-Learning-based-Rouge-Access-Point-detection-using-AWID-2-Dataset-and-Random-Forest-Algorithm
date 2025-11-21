#!/usr/bin/env python3
"""
AWID-2 Dataset Random Forest Trainer
For Rogue Access Point Detection Capstone Project

This script processes the AWID-2 dataset and trains a Random Forest classifier
for detecting rogue access points and various attack types.

Usage:
    python awid2_rf_trainer.py --input data/datasets/1 --output data/models/
"""

import os
import sys
import json
import logging
import argparse
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.metrics import classification_report, confusion_matrix
import joblib
import warnings

# Suppress warnings for cleaner output
warnings.filterwarnings('ignore')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(f'awid2_training_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log')
    ]
)
logger = logging.getLogger(__name__)


class AWID2Processor:
    """Handles AWID-2 dataset preprocessing and feature engineering"""
    
    def __init__(self):
        self.encoders = {}
        self.scaler = StandardScaler()
        self.feature_columns = []
        self.mac_columns = []
        
    def detect_mac_address(self, value):
        """Check if a value is a MAC address format"""
        if pd.isna(value):
            return False
        if isinstance(value, str):
            # MAC address pattern: xx:xx:xx:xx:xx:xx
            parts = str(value).split(':')
            if len(parts) == 6:
                try:
                    # Check if all parts are valid hex
                    all(int(part, 16) for part in parts if part)
                    return True
                except:
                    pass
        return False
    
    def extract_oui(self, mac_address):
        """Extract OUI (first 3 bytes) from MAC address"""
        if pd.isna(mac_address) or mac_address == '?':
            return None
        if isinstance(mac_address, str) and ':' in mac_address:
            parts = mac_address.split(':')
            if len(parts) >= 3:
                return ':'.join(parts[:3])
        return None
    
    def convert_hex_to_int(self, value):
        """Convert hex strings to integers"""
        if pd.isna(value) or value == '?':
            return np.nan
        if isinstance(value, str):
            # Check for hex format
            if value.startswith('0x') or value.startswith('0X'):
                try:
                    return int(value, 16)
                except:
                    return np.nan
        return value
    
    def process_dataset(self, df):
        """Main processing pipeline for AWID-2 dataset"""
        logger.info(f"Processing dataset with shape: {df.shape}")
        
        # Replace '?' with NaN
        df = df.replace('?', np.nan)
        
        # Identify the last column as class label
        class_col_idx = df.shape[1] - 1
        df.rename(columns={class_col_idx: 'class'}, inplace=True)
        logger.info(f"Class distribution:\n{df['class'].value_counts()}")
        
        # Process each column
        processed_columns = []
        
        for col_idx in range(class_col_idx):
            col = df.iloc[:, col_idx]
            col_name = f"col_{col_idx}"
            
            # Sample values to determine column type
            sample_values = col.dropna().head(100)
            
            # Check if column contains MAC addresses
            if any(self.detect_mac_address(val) for val in sample_values):
                logger.info(f"Column {col_idx}: Detected as MAC address column")
                self.mac_columns.append(col_idx)
                
                # Create presence indicator
                presence_col = f"{col_name}_present"
                df[presence_col] = (~col.isna() & (col != 'ff:ff:ff:ff:ff:ff')).astype(int)
                processed_columns.append(presence_col)
                
                # Create OUI feature
                oui_col = f"{col_name}_oui"
                df[oui_col] = col.apply(self.extract_oui)
                
                # Encode OUI as categorical
                if df[oui_col].notna().any():
                    encoder = LabelEncoder()
                    # Fill NaN with a placeholder for encoding
                    oui_values = df[oui_col].fillna('unknown')
                    df[f"{oui_col}_encoded"] = encoder.fit_transform(oui_values)
                    self.encoders[f"{oui_col}_encoded"] = encoder
                    processed_columns.append(f"{oui_col}_encoded")
                
                # Drop the original MAC column
                df.drop(columns=[col_idx], inplace=True)
            
            else:
                # Try to convert to numeric
                # First handle hex values
                col_converted = col.apply(self.convert_hex_to_int)
                
                # Try numeric conversion
                try:
                    numeric_col = pd.to_numeric(col_converted, errors='coerce')
                    non_null_ratio = numeric_col.notna().sum() / len(numeric_col)
                    
                    if non_null_ratio > 0.5:  # More than 50% successfully converted
                        df[col_name] = numeric_col
                        processed_columns.append(col_name)
                        logger.debug(f"Column {col_idx}: Converted to numeric")
                    else:
                        # Treat as categorical
                        if col.notna().any():
                            encoder = LabelEncoder()
                            # Handle unknown categories
                            col_filled = col.fillna('unknown')
                            df[f"{col_name}_encoded"] = encoder.fit_transform(col_filled)
                            self.encoders[f"{col_name}_encoded"] = encoder
                            processed_columns.append(f"{col_name}_encoded")
                            logger.debug(f"Column {col_idx}: Encoded as categorical")
                except:
                    # If numeric conversion fails, treat as categorical
                    if col.notna().any():
                        unique_values = col.nunique()
                        if unique_values < 100:  # Only encode if reasonable number of categories
                            encoder = LabelEncoder()
                            col_filled = col.fillna('unknown')
                            df[f"{col_name}_encoded"] = encoder.fit_transform(col_filled)
                            self.encoders[f"{col_name}_encoded"] = encoder
                            processed_columns.append(f"{col_name}_encoded")
                            logger.debug(f"Column {col_idx}: Encoded as categorical with {unique_values} unique values")
        
        # Keep only processed columns and class
        self.feature_columns = processed_columns
        df = df[processed_columns + ['class']]
        
        # Fill remaining NaN values with 0
        df[processed_columns] = df[processed_columns].fillna(0)
        
        logger.info(f"Final dataset shape: {df.shape}")
        logger.info(f"Number of features: {len(self.feature_columns)}")
        
        return df


class AWID2Trainer:
    """Handles model training for AWID-2 dataset"""
    
    def __init__(self, processor):
        self.processor = processor
        self.model = None
        self.label_encoder = LabelEncoder()
        
    def sample_dataset(self, df, target_size=250000):
        """
        Sample dataset with priority on specific attack types
        """
        priority_classes = ["normal", "impersonation", "flooding", "injection"]
        samples = []
        
        # Calculate samples per class
        class_counts = df['class'].value_counts()
        
        # First, get samples from priority classes
        remaining_size = target_size
        for cls in priority_classes:
            if cls in class_counts.index:
                # Take proportional sample, but ensure minimum representation
                cls_data = df[df['class'] == cls]
                n_samples = min(
                    max(int(target_size * 0.15), 1000),  # At least 15% or 1000 samples
                    len(cls_data),
                    remaining_size // 2  # Don't take more than half of remaining
                )
                
                if n_samples > 0:
                    samples.append(cls_data.sample(n=n_samples, random_state=42))
                    remaining_size -= n_samples
                    logger.info(f"Sampled {n_samples} from class '{cls}'")
        
        # Add samples from other classes if space remains
        other_classes = [c for c in class_counts.index if c not in priority_classes]
        if remaining_size > 0 and other_classes:
            other_data = df[df['class'].isin(other_classes)]
            if len(other_data) > 0:
                n_other = min(remaining_size, len(other_data))
                samples.append(other_data.sample(n=n_other, random_state=42))
                logger.info(f"Sampled {n_other} from other classes")
        
        # Combine all samples
        if samples:
            sampled_df = pd.concat(samples, ignore_index=True)
            # Shuffle the final dataset
            sampled_df = sampled_df.sample(frac=1, random_state=42).reset_index(drop=True)
            
            logger.info(f"Final sample size: {len(sampled_df)}")
            logger.info(f"Final class distribution:\n{sampled_df['class'].value_counts()}")
            
            return sampled_df
        else:
            logger.warning("No samples collected, using entire dataset")
            return df
    
    def train_model(self, df):
        """Train Random Forest classifier"""
        logger.info("Starting model training...")
        
        # Separate features and labels
        X = df[self.processor.feature_columns]
        y = df['class']
        
        # Encode labels
        y_encoded = self.label_encoder.fit_transform(y)
        
        # Split data
        X_train, X_test, y_train, y_test = train_test_split(
            X, y_encoded, test_size=0.2, random_state=42, stratify=y_encoded
        )
        
        # Scale features
        X_train_scaled = self.processor.scaler.fit_transform(X_train)
        X_test_scaled = self.processor.scaler.transform(X_test)
        
        # Initialize Random Forest with conservative parameters to prevent overfitting
        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=15,
            min_samples_split=20,
            min_samples_leaf=10,
            max_features='sqrt',
            class_weight='balanced',
            random_state=42,
            n_jobs=-1
        )
        
        logger.info("Training Random Forest model...")
        self.model.fit(X_train_scaled, y_train)
        
        # Evaluate
        train_score = self.model.score(X_train_scaled, y_train)
        test_score = self.model.score(X_test_scaled, y_test)
        
        logger.info(f"Training accuracy: {train_score:.4f}")
        logger.info(f"Test accuracy: {test_score:.4f}")
        
        # Get predictions for detailed metrics
        y_pred = self.model.predict(X_test_scaled)
        
        # Classification report
        class_names = self.label_encoder.classes_
        report = classification_report(y_test, y_pred, target_names=class_names, output_dict=True)
        
        logger.info("\nClassification Report:")
        for class_name in class_names:
            if class_name in report:
                metrics = report[class_name]
                logger.info(f"  {class_name}:")
                logger.info(f"    Precision: {metrics['precision']:.4f}")
                logger.info(f"    Recall: {metrics['recall']:.4f}")
                logger.info(f"    F1-Score: {metrics['f1-score']:.4f}")
        
        # Feature importance
        feature_importance = pd.DataFrame({
            'feature': self.processor.feature_columns,
            'importance': self.model.feature_importances_
        }).sort_values('importance', ascending=False)
        
        logger.info("\nTop 10 Most Important Features:")
        for idx, row in feature_importance.head(10).iterrows():
            logger.info(f"  {row['feature']}: {row['importance']:.4f}")
        
        return {
            'train_accuracy': train_score,
            'test_accuracy': test_score,
            'classification_report': report,
            'feature_importance': feature_importance.to_dict('records')
        }


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Train Random Forest on AWID-2 dataset')
    parser.add_argument('--input', type=str, default='data/datasets/1',
                      help='Path to AWID-2 dataset file')
    parser.add_argument('--output', type=str, default='data/models/',
                      help='Output directory for model and metadata')
    parser.add_argument('--sample-size', type=int, default=250000,
                      help='Number of samples to use for training')
    
    args = parser.parse_args()
    
    # Create output directory if it doesn't exist
    output_dir = Path(args.output)
    output_dir.mkdir(parents=True, exist_ok=True)
    
    try:
        # Load dataset
        logger.info(f"Loading dataset from: {args.input}")
        df = pd.read_csv(args.input, header=None, low_memory=False)
        logger.info(f"Loaded dataset with shape: {df.shape}")
        
        # Process dataset
        processor = AWID2Processor()
        df_processed = processor.process_dataset(df)
        
        # Sample dataset
        trainer = AWID2Trainer(processor)
        df_sampled = trainer.sample_dataset(df_processed, target_size=args.sample_size)
        
        # Train model
        metrics = trainer.train_model(df_sampled)
        
        # Save model and metadata
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # Save model
        model_path = output_dir / f"awid_rf_model_{timestamp}.pkl"
        joblib.dump(trainer.model, model_path)
        logger.info(f"Model saved to: {model_path}")
        
        # Save scaler
        scaler_path = output_dir / f"awid_scaler_{timestamp}.pkl"
        joblib.dump(processor.scaler, scaler_path)
        logger.info(f"Scaler saved to: {scaler_path}")
        
        # Save encoders
        encoders_path = output_dir / f"awid_encoders_{timestamp}.pkl"
        joblib.dump({
            'feature_encoders': processor.encoders,
            'label_encoder': trainer.label_encoder
        }, encoders_path)
        logger.info(f"Encoders saved to: {encoders_path}")
        
        # Save feature metadata
        features_metadata = {
            'timestamp': timestamp,
            'feature_columns': processor.feature_columns,
            'num_features': len(processor.feature_columns),
            'mac_column_indices': processor.mac_columns,
            'class_labels': trainer.label_encoder.classes_.tolist(),
            'model_params': trainer.model.get_params(),
            'metrics': {
                'train_accuracy': metrics['train_accuracy'],
                'test_accuracy': metrics['test_accuracy'],
                'weighted_f1': metrics['classification_report']['weighted avg']['f1-score']
            },
            'top_features': metrics['feature_importance'][:20]  # Top 20 features
        }
        
        features_path = output_dir / f"features_{timestamp}.json"
        with open(features_path, 'w') as f:
            json.dump(features_metadata, f, indent=2)
        logger.info(f"Features metadata saved to: {features_path}")
        
        # Also save simplified versions with standard names for easy access
        joblib.dump(trainer.model, output_dir / "awid_rf_model.pkl")
        joblib.dump(processor.scaler, output_dir / "awid_scaler.pkl")
        joblib.dump({
            'feature_encoders': processor.encoders,
            'label_encoder': trainer.label_encoder
        }, output_dir / "awid_encoders.pkl")
        
        with open(output_dir / "features.json", 'w') as f:
            json.dump(features_metadata, f, indent=2)
        
        logger.info("\n" + "="*50)
        logger.info("Training completed successfully!")
        logger.info(f"Final Test Accuracy: {metrics['test_accuracy']:.4f}")
        logger.info(f"Weighted F1-Score: {metrics['classification_report']['weighted avg']['f1-score']:.4f}")
        logger.info("="*50)
        
        return 0
        
    except Exception as e:
        logger.error(f"Error during training: {str(e)}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())