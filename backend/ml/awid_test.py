"""
Simple Direct Model Tester
==========================

No timestamp BS. Just loads your trained model and tests it.
"""

import pandas as pd
import numpy as np
import joblib
import json
from pathlib import Path
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score, f1_score, precision_score, recall_score
import warnings
warnings.filterwarnings('ignore')

class SimpleDirectTester:
    def __init__(self, data_dir="data"):
        self.data_dir = Path(data_dir)
        self.models_dir = self.data_dir / "models"
        
    def load_any_model(self):
        """Load any trained model that exists."""
        print("Looking for trained models...")
        
        # Find any model file
        model_files = []
        for pattern in ["*.pkl"]:
            model_files.extend(list(self.models_dir.glob(pattern)))
        
        model_files = [f for f in model_files if 'random_forest' in f.name or 'decision_tree' in f.name or 'enhanced' in f.name]
        
        if not model_files:
            raise FileNotFoundError("No model files found. Train a model first.")
        
        # Get the newest one
        latest_model = max(model_files, key=lambda x: x.stat().st_mtime)
        print(f"Loading model: {latest_model.name}")
        
        self.model = joblib.load(latest_model)
        
        # Try to load encoders - any encoders file will do
        encoder_files = list(self.models_dir.glob("*encoder*.pkl"))
        if encoder_files:
            encoder_file = max(encoder_files, key=lambda x: x.stat().st_mtime)
            self.encoders = joblib.load(encoder_file)
            print(f"Loaded encoders: {encoder_file.name}")
        else:
            self.encoders = {}
            print("No encoders found")
        
        # Try to load feature selector - any will do
        fs_files = list(self.models_dir.glob("*feature_selector*.pkl"))
        if fs_files:
            fs_file = max(fs_files, key=lambda x: x.stat().st_mtime)
            self.feature_selector = joblib.load(fs_file)
            print(f"Loaded feature selector: {fs_file.name}")
        else:
            self.feature_selector = None
            print("No feature selector found")
        
        # Get class names if possible
        if 'target_encoder' in self.encoders:
            self.class_names = list(self.encoders['target_encoder'].classes_)
            print(f"Classes: {self.class_names}")
        else:
            self.class_names = []
    
    def load_test_data(self, max_samples=20000):
        """Load test data from datatest folder."""
        test_path = self.data_dir / "datatest" / "1"
        
        if not test_path.exists():
            raise FileNotFoundError(f"Test data not found at {test_path}")
        
        print(f"Loading test data from {test_path}")
        
        # Load column names if available
        col_names_path = self.data_dir / "col_names.txt"
        if col_names_path.exists():
            with open(col_names_path, 'r') as f:
                col_names = [line.strip() for line in f if line.strip()]
            print(f"Using {len(col_names)} column names")
        else:
            col_names = None
            print("No column names file found")
        
        # Load test data
        try:
            df = pd.read_csv(test_path, nrows=max_samples, na_values=['?'])
            
            if col_names and len(df.columns) == len(col_names):
                df.columns = col_names
                print("Applied column names")
            
            print(f"Loaded test data: {df.shape}")
            return df
            
        except Exception as e:
            print(f"Error loading test data: {e}")
            raise
    
    def preprocess_test_data(self, df):
        """Basic preprocessing to match training."""
        print("Preprocessing test data...")
        
        if 'class' not in df.columns:
            raise ValueError("'class' column not found in test data")
        
        # Separate features and target
        y = df['class'].copy()
        X = df.drop(columns=['class'])
        
        # Remove rows with missing values
        missing_mask = X.isnull().any(axis=1) | y.isnull()
        X = X[~missing_mask]
        y = y[~missing_mask]
        print(f"Removed {missing_mask.sum()} rows with missing values")
        
        # Handle categorical columns
        for col in X.columns:
            if X[col].dtypes == 'object':
                if col in self.encoders:
                    try:
                        # Handle unknown categories
                        known_cats = self.encoders[col].classes_
                        X[col] = X[col].astype(str)
                        unknown_mask = ~X[col].isin(known_cats)
                        if unknown_mask.any():
                            X.loc[unknown_mask, col] = known_cats[0]
                        X[col] = self.encoders[col].transform(X[col])
                    except:
                        # Drop problematic columns
                        X = X.drop(columns=[col])
                else:
                    # Drop unencoded columns
                    X = X.drop(columns=[col])
        
        # Encode target
        if 'target_encoder' in self.encoders:
            try:
                y = self.encoders['target_encoder'].transform(y.astype(str))
            except:
                print("Warning: Could not encode target")
        
        # Convert to arrays
        X_array = X.values.astype(np.float32)
        y_array = np.array(y)
        
        # Apply feature selector if available
        if self.feature_selector:
            try:
                X_array = self.feature_selector.transform(X_array)
                print("Applied feature selector")
            except:
                print("Could not apply feature selector")
        
        print(f"Final preprocessed shape: {X_array.shape}")
        return X_array, y_array
    
    def evaluate_model(self, X_test, y_test):
        """Evaluate the model."""
        print("Evaluating model...")
        
        # Make predictions
        y_pred = self.model.predict(X_test)
        
        # Calculate metrics
        accuracy = accuracy_score(y_test, y_pred)
        f1_macro = f1_score(y_test, y_pred, average='macro', zero_division=0)
        f1_weighted = f1_score(y_test, y_pred, average='weighted', zero_division=0)
        precision = precision_score(y_test, y_pred, average='macro', zero_division=0)
        recall = recall_score(y_test, y_pred, average='macro', zero_division=0)
        
        # Print results
        print("\n" + "="*50)
        print("TEST RESULTS")
        print("="*50)
        print(f"Test Samples: {len(y_test):,}")
        print(f"Accuracy: {accuracy:.4f} ({accuracy*100:.1f}%)")
        print(f"F1 (Macro): {f1_macro:.4f}")
        print(f"F1 (Weighted): {f1_weighted:.4f}")
        print(f"Precision: {precision:.4f}")
        print(f"Recall: {recall:.4f}")
        
        # Confusion matrix
        cm = confusion_matrix(y_test, y_pred)
        print(f"\nConfusion Matrix:")
        print(cm)
        
        # Classification report
        target_names = self.class_names if self.class_names else None
        print(f"\nDetailed Classification Report:")
        print(classification_report(y_test, y_pred, target_names=target_names, zero_division=0))
        
        return {
            'accuracy': accuracy,
            'f1_macro': f1_macro,
            'f1_weighted': f1_weighted,
            'precision': precision,
            'recall': recall
        }
    
    def run_test(self, max_samples=20000):
        """Run the complete test."""
        print("Starting direct model test...")
        
        try:
            # Load model
            self.load_any_model()
            
            # Load test data
            test_df = self.load_test_data(max_samples)
            
            # Preprocess
            X_test, y_test = self.preprocess_test_data(test_df)
            
            # Evaluate
            results = self.evaluate_model(X_test, y_test)
            
            print(f"\nTest completed successfully!")
            return results
            
        except Exception as e:
            print(f"Test failed: {e}")
            import traceback
            traceback.print_exc()
            return None

def main():
    """Run the test."""
    tester = SimpleDirectTester(data_dir="data")
    results = tester.run_test(max_samples=15000)
    
    if results:
        print("\nSUMMARY:")
        print(f"Your model achieved {results['accuracy']*100:.1f}% accuracy")
        print(f"F1-score: {results['f1_macro']:.3f}")
        
        if results['f1_macro'] >= 0.7:
            print("Performance: Excellent for thesis!")
        elif results['f1_macro'] >= 0.6:
            print("Performance: Good for academic work")
        else:
            print("Performance: May need improvement")

if __name__ == "__main__":
    main()