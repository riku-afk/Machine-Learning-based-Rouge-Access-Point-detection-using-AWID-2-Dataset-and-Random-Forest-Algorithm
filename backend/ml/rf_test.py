#!/usr/bin/env python3
"""
AWID-2 Dataset Random Forest Model Tester
For Rogue Access Point Detection Capstone Project

This script tests a trained Random Forest model on the AWID-2 test dataset,
using the same preprocessing pipeline as the training script.

Usage:
    python awid2_rf_tester.py --test-data data/datatest/1 --model-dir data/models/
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
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report
)
from sklearn.preprocessing import LabelEncoder, StandardScaler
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
        logging.FileHandler(f'awid2_testing_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log')
    ]
)
logger = logging.getLogger(__name__)


class AWID2TestProcessor:
    """Handles AWID-2 test dataset preprocessing to match training pipeline"""
    
    def __init__(self, features_metadata, encoders, scaler):
        self.features_metadata = features_metadata
        self.encoders = encoders
        self.scaler = scaler
        self.feature_columns = features_metadata['feature_columns']
        self.mac_column_indices = features_metadata.get('mac_column_indices', [])
        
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
    
    def process_test_dataset(self, df):
        """Process test dataset using the same pipeline as training"""
        logger.info(f"Processing test dataset with shape: {df.shape}")
        
        # Replace '?' with NaN
        df = df.replace('?', np.nan)
        
        # Identify the last column as class label
        class_col_idx = df.shape[1] - 1
        df.rename(columns={class_col_idx: 'class'}, inplace=True)
        
        # Store the class column for later
        y_true = df['class'].copy()
        
        logger.info(f"Test class distribution:\n{y_true.value_counts()}")
        
        # Create a new dataframe for processed features
        processed_df = pd.DataFrame()
        
        # Process columns in the same way as training
        for col_idx in range(class_col_idx):
            col = df.iloc[:, col_idx]
            col_name = f"col_{col_idx}"
            
            # Check if this was a MAC address column during training
            if col_idx in self.mac_column_indices:
                logger.debug(f"Column {col_idx}: Processing as MAC address column")
                
                # Create presence indicator
                presence_col = f"{col_name}_present"
                processed_df[presence_col] = (~col.isna() & (col != 'ff:ff:ff:ff:ff:ff')).astype(int)
                
                # Create OUI feature
                oui_col = f"{col_name}_oui"
                oui_values = col.apply(self.extract_oui)
                
                # Encode OUI using the trained encoder if it exists
                oui_encoded_col = f"{oui_col}_encoded"
                if oui_encoded_col in self.encoders['feature_encoders']:
                    encoder = self.encoders['feature_encoders'][oui_encoded_col]
                    # Fill NaN with 'unknown' for encoding
                    oui_values_filled = oui_values.fillna('unknown')
                    
                    # Handle unknown OUIs not seen during training
                    try:
                        processed_df[oui_encoded_col] = encoder.transform(oui_values_filled)
                    except ValueError:
                        # If there are unknown categories, map them to the most common class
                        known_classes = set(encoder.classes_)
                        encoded_values = []
                        for val in oui_values_filled:
                            if val in known_classes:
                                encoded_values.append(encoder.transform([val])[0])
                            else:
                                # Use the encoding for 'unknown' or 0 if not available
                                if 'unknown' in known_classes:
                                    encoded_values.append(encoder.transform(['unknown'])[0])
                                else:
                                    encoded_values.append(0)
                        processed_df[oui_encoded_col] = encoded_values
            
            else:
                # Process non-MAC columns
                # First handle hex values
                col_converted = col.apply(self.convert_hex_to_int)
                
                # Check if this column should be numeric or categorical based on training
                if col_name in self.feature_columns:
                    # This was a numeric column during training
                    try:
                        numeric_col = pd.to_numeric(col_converted, errors='coerce')
                        processed_df[col_name] = numeric_col
                        logger.debug(f"Column {col_idx}: Processed as numeric")
                    except:
                        processed_df[col_name] = 0  # Default to 0 if conversion fails
                
                elif f"{col_name}_encoded" in self.feature_columns:
                    # This was a categorical column during training
                    if f"{col_name}_encoded" in self.encoders['feature_encoders']:
                        encoder = self.encoders['feature_encoders'][f"{col_name}_encoded"]
                        col_filled = col.fillna('unknown')
                        
                        # Handle unknown categories
                        try:
                            processed_df[f"{col_name}_encoded"] = encoder.transform(col_filled)
                        except ValueError:
                            known_classes = set(encoder.classes_)
                            encoded_values = []
                            for val in col_filled:
                                if val in known_classes:
                                    encoded_values.append(encoder.transform([val])[0])
                                else:
                                    # Use the encoding for 'unknown' or 0
                                    if 'unknown' in known_classes:
                                        encoded_values.append(encoder.transform(['unknown'])[0])
                                    else:
                                        encoded_values.append(0)
                            processed_df[f"{col_name}_encoded"] = encoded_values
                        logger.debug(f"Column {col_idx}: Processed as categorical")
        
        # Ensure all required features are present
        for feature in self.feature_columns:
            if feature not in processed_df.columns:
                logger.warning(f"Feature '{feature}' not found in processed data, adding with zeros")
                processed_df[feature] = 0
        
        # Reorder columns to match training feature order
        processed_df = processed_df[self.feature_columns]
        
        # Fill any remaining NaN values with 0
        processed_df = processed_df.fillna(0)
        
        logger.info(f"Final test dataset shape: {processed_df.shape}")
        logger.info(f"Number of features: {len(self.feature_columns)}")
        
        return processed_df, y_true


class AWID2ModelTester:
    """Handles model testing and evaluation"""
    
    def __init__(self, model, label_encoder, scaler):
        self.model = model
        self.label_encoder = label_encoder
        self.scaler = scaler
        
    def format_confusion_matrix(self, cm, class_names):
        """Format confusion matrix for nice display"""
        # Calculate column widths
        col_width = max(len(name) for name in class_names) + 2
        col_width = max(col_width, 10)
        
        # Header
        output = "\n" + "="*70 + "\n"
        output += "CONFUSION MATRIX\n"
        output += "="*70 + "\n\n"
        
        # Column headers
        output += " " * (col_width + 5) + "PREDICTED\n"
        output += " " * col_width + "|"
        for name in class_names:
            output += f"{name:^{col_width}}|"
        output += "\n"
        output += "-" * (col_width * (len(class_names) + 1) + len(class_names) + 1) + "\n"
        
        # Rows
        for i, name in enumerate(class_names):
            if i == len(class_names) // 2:
                output += f"{'ACTUAL':^{col_width-2}}"
            else:
                output += " " * (col_width - 2)
            output += f"{name[:col_width-2]:>{col_width-2}} |"
            for j in range(len(class_names)):
                output += f"{cm[i, j]:^{col_width}}|"
            output += "\n"
        
        output += "="*70 + "\n"
        
        return output
    
    def evaluate_model(self, X_test, y_true):
        """Evaluate model performance on test data"""
        logger.info("Starting model evaluation...")
        
        # Encode true labels
        try:
            y_true_encoded = self.label_encoder.transform(y_true)
        except ValueError as e:
            # Handle unseen classes in test data
            logger.warning("Found unseen classes in test data, handling them...")
            known_classes = set(self.label_encoder.classes_)
            y_true_filtered = []
            X_test_filtered = []
            
            for i, label in enumerate(y_true):
                if label in known_classes:
                    y_true_filtered.append(label)
                    X_test_filtered.append(X_test.iloc[i])
                else:
                    logger.debug(f"Skipping unseen class: {label}")
            
            if not y_true_filtered:
                raise ValueError("No valid test samples after filtering unseen classes")
            
            X_test = pd.DataFrame(X_test_filtered).reset_index(drop=True)
            y_true = pd.Series(y_true_filtered).reset_index(drop=True)
            y_true_encoded = self.label_encoder.transform(y_true)
        
        # Scale features
        X_test_scaled = self.scaler.transform(X_test)
        
        # Make predictions
        logger.info("Making predictions...")
        y_pred = self.model.predict(X_test_scaled)
        y_pred_proba = self.model.predict_proba(X_test_scaled)
        
        # Calculate metrics
        accuracy = accuracy_score(y_true_encoded, y_pred)
        
        # Calculate per-class and average metrics
        class_names = self.label_encoder.classes_
        precision = precision_score(y_true_encoded, y_pred, average=None, zero_division=0)
        recall = recall_score(y_true_encoded, y_pred, average=None, zero_division=0)
        f1 = f1_score(y_true_encoded, y_pred, average=None, zero_division=0)
        
        # Calculate weighted averages
        precision_weighted = precision_score(y_true_encoded, y_pred, average='weighted', zero_division=0)
        recall_weighted = recall_score(y_true_encoded, y_pred, average='weighted', zero_division=0)
        f1_weighted = f1_score(y_true_encoded, y_pred, average='weighted', zero_division=0)
        
        # Calculate macro averages
        precision_macro = precision_score(y_true_encoded, y_pred, average='macro', zero_division=0)
        recall_macro = recall_score(y_true_encoded, y_pred, average='macro', zero_division=0)
        f1_macro = f1_score(y_true_encoded, y_pred, average='macro', zero_division=0)
        
        # Confusion matrix
        cm = confusion_matrix(y_true_encoded, y_pred)
        
        # Print results
        print("\n" + "="*70)
        print("MODEL EVALUATION RESULTS")
        print("="*70)
        
        print(f"\nTest Dataset Size: {len(X_test)} samples")
        print(f"Number of Features: {X_test.shape[1]}")
        print(f"Number of Classes: {len(class_names)}")
        
        print("\n" + "-"*70)
        print("OVERALL METRICS")
        print("-"*70)
        print(f"Accuracy:          {accuracy:.4f}")
        print(f"Weighted F1-Score: {f1_weighted:.4f}")
        print(f"Macro F1-Score:    {f1_macro:.4f}")
        
        print("\n" + "-"*70)
        print("PER-CLASS METRICS")
        print("-"*70)
        print(f"{'Class':<20} {'Precision':>10} {'Recall':>10} {'F1-Score':>10} {'Support':>10}")
        print("-"*70)
        
        for i, class_name in enumerate(class_names):
            support = np.sum(y_true_encoded == i)
            print(f"{class_name[:20]:<20} {precision[i]:>10.4f} {recall[i]:>10.4f} {f1[i]:>10.4f} {support:>10}")
        
        print("-"*70)
        support_total = len(y_true_encoded)
        print(f"{'Weighted Avg':<20} {precision_weighted:>10.4f} {recall_weighted:>10.4f} {f1_weighted:>10.4f} {support_total:>10}")
        print(f"{'Macro Avg':<20} {precision_macro:>10.4f} {recall_macro:>10.4f} {f1_macro:>10.4f} {support_total:>10}")
        
        # Print confusion matrix
        cm_formatted = self.format_confusion_matrix(cm, class_names)
        print(cm_formatted)
        
        # Print top misclassifications
        print("\n" + "-"*70)
        print("TOP MISCLASSIFICATIONS")
        print("-"*70)
        
        misclassifications = []
        for i in range(len(class_names)):
            for j in range(len(class_names)):
                if i != j and cm[i, j] > 0:
                    misclassifications.append({
                        'actual': class_names[i],
                        'predicted': class_names[j],
                        'count': cm[i, j]
                    })
        
        misclassifications.sort(key=lambda x: x['count'], reverse=True)
        
        print(f"{'Actual Class':<20} {'Predicted As':<20} {'Count':>10}")
        print("-"*50)
        for misc in misclassifications[:10]:  # Top 10 misclassifications
            print(f"{misc['actual'][:20]:<20} {misc['predicted'][:20]:<20} {misc['count']:>10}")
        
        print("\n" + "="*70)
        
        # Log detailed metrics
        logger.info(f"Evaluation completed - Accuracy: {accuracy:.4f}, F1-Score: {f1_weighted:.4f}")
        
        # Return metrics dictionary
        return {
            'accuracy': accuracy,
            'precision_weighted': precision_weighted,
            'recall_weighted': recall_weighted,
            'f1_weighted': f1_weighted,
            'precision_macro': precision_macro,
            'recall_macro': recall_macro,
            'f1_macro': f1_macro,
            'confusion_matrix': cm.tolist(),
            'per_class_metrics': {
                class_name: {
                    'precision': precision[i],
                    'recall': recall[i],
                    'f1_score': f1[i],
                    'support': int(np.sum(y_true_encoded == i))
                }
                for i, class_name in enumerate(class_names)
            }
        }


def main():
    """Main execution function"""
    parser = argparse.ArgumentParser(description='Test Random Forest model on AWID-2 test dataset')
    parser.add_argument('--test-data', type=str, default='data/datatest/1',
                      help='Path to AWID-2 test dataset file')
    parser.add_argument('--model-dir', type=str, default='data/models/',
                      help='Directory containing model and metadata files')
    parser.add_argument('--model-name', type=str, default='awid_rf_model.pkl',
                      help='Name of the model file')
    
    args = parser.parse_args()
    
    try:
        model_dir = Path(args.model_dir)
        
        # Load model and metadata
        logger.info(f"Loading model from: {model_dir / args.model_name}")
        model = joblib.load(model_dir / args.model_name)
        
        # Load scaler
        scaler_path = model_dir / "awid_scaler.pkl"
        if not scaler_path.exists():
            # Try to find a timestamped version
            scaler_files = list(model_dir.glob("awid_scaler_*.pkl"))
            if scaler_files:
                scaler_path = scaler_files[-1]  # Use the most recent
        logger.info(f"Loading scaler from: {scaler_path}")
        scaler = joblib.load(scaler_path)
        
        # Load encoders
        encoders_path = model_dir / "awid_encoders.pkl"
        if not encoders_path.exists():
            # Try to find a timestamped version
            encoder_files = list(model_dir.glob("awid_encoders_*.pkl"))
            if encoder_files:
                encoders_path = encoder_files[-1]  # Use the most recent
        logger.info(f"Loading encoders from: {encoders_path}")
        encoders = joblib.load(encoders_path)
        
        # Load features metadata
        features_path = model_dir / "features.json"
        if not features_path.exists():
            # Try to find a timestamped version
            features_files = list(model_dir.glob("features_*.json"))
            if features_files:
                features_path = features_files[-1]  # Use the most recent
        logger.info(f"Loading features metadata from: {features_path}")
        with open(features_path, 'r') as f:
            features_metadata = json.load(f)
        
        # Load test dataset
        logger.info(f"Loading test dataset from: {args.test_data}")
        df_test = pd.read_csv(args.test_data, header=None, low_memory=False)
        logger.info(f"Loaded test dataset with shape: {df_test.shape}")
        
        # Process test dataset
        processor = AWID2TestProcessor(features_metadata, encoders, scaler)
        X_test, y_test = processor.process_test_dataset(df_test)
        
        # Evaluate model
        tester = AWID2ModelTester(model, encoders['label_encoder'], scaler)
        metrics = tester.evaluate_model(X_test, y_test)
        
        # Save metrics to file
        metrics_output_path = Path(args.model_dir) / f"test_metrics_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        with open(metrics_output_path, 'w') as f:
            json.dump(metrics, f, indent=2)
        logger.info(f"Test metrics saved to: {metrics_output_path}")
        
        # Print summary
        print("\n" + "="*70)
        print("TESTING COMPLETED SUCCESSFULLY")
        print("="*70)
        print(f"Model: {args.model_name}")
        print(f"Test Dataset: {args.test_data}")
        print(f"Final Accuracy: {metrics['accuracy']:.4f}")
        print(f"Final F1-Score (Weighted): {metrics['f1_weighted']:.4f}")
        print("="*70)
        
        return 0
        
    except FileNotFoundError as e:
        logger.error(f"Required file not found: {str(e)}")
        logger.error("Please ensure the model has been trained first using awid2_rf_trainer.py")
        return 1
        
    except Exception as e:
        logger.error(f"Error during testing: {str(e)}", exc_info=True)
        return 1


if __name__ == "__main__":
    sys.exit(main())