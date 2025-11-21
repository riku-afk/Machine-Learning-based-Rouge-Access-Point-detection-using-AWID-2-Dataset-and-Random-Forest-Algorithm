#!/usr/bin/env python3
"""
Improved AWID-2 Dataset Processor for Rogue AP Detection
Handles proper feature extraction and engineering
"""

import pandas as pd
import numpy as np
from pathlib import Path
import json
import logging
from sklearn.preprocessing import LabelEncoder, StandardScaler
from sklearn.feature_selection import SelectKBest, chi2, f_classif
from sklearn.impute import SimpleImputer
from collections import Counter
import pickle
import sys
import warnings
warnings.filterwarnings('ignore')

# Import column definitions
from awid_columns import get_awid2_columns, get_important_features_for_rogue_ap, get_feature_groups

class ImprovedAWIDProcessor:
    def __init__(self, input_file, output_dir="data/processed"):
        self.input_file = Path(input_file)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Setup logging
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler('data/logs/awid_processing.log', encoding='utf-8'),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        
        # Get column definitions
        self.columns = get_awid2_columns()
        self.important_features = get_important_features_for_rogue_ap()
        self.feature_groups = get_feature_groups()
        
        # Feature engineering components
        self.imputer = SimpleImputer(strategy='median')
        self.scaler = StandardScaler()
        self.label_encoder = LabelEncoder()
        self.feature_selector = None
        
    def load_and_sample_data(self, target_samples=500000):
        """
        Load and sample AWID-2 dataset with stratified sampling
        """
        self.logger.info("=" * 60)
        self.logger.info("LOADING AWID-2 DATASET")
        self.logger.info("=" * 60)
        
        # First pass: count total records and class distribution
        self.logger.info("First pass: Analyzing dataset...")
        total_records = 0
        class_counts = Counter()
        
        with open(self.input_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line in f:
                total_records += 1
                fields = line.strip().split(',')
                if len(fields) == 155:
                    class_label = fields[-1].strip().lower()
                    class_counts[class_label] += 1
                    
                if total_records % 100000 == 0:
                    self.logger.info(f"  Analyzed {total_records:,} records...")
        
        self.logger.info(f"Total records: {total_records:,}")
        self.logger.info(f"Class distribution: {dict(class_counts)}")
        
        # Calculate stratified sampling rates
        sampling_rate = min(1.0, target_samples / total_records)
        
        # Ensure we get balanced samples for minority classes
        min_class_size = min(class_counts.values())
        samples_per_class = min(min_class_size, target_samples // len(class_counts))
        
        self.logger.info(f"Sampling strategy: {samples_per_class:,} samples per class")
        
        # Second pass: Stratified sampling
        self.logger.info("Second pass: Sampling data...")
        sampled_data = {cls: [] for cls in class_counts.keys()}
        
        with open(self.input_file, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f):
                fields = line.strip().split(',')
                if len(fields) == 155:
                    class_label = fields[-1].strip().lower()
                    
                    # Sample if we haven't reached the target for this class
                    if len(sampled_data[class_label]) < samples_per_class:
                        if np.random.random() < sampling_rate * 2:  # Oversample to ensure we get enough
                            sampled_data[class_label].append(fields)
                
                if line_num % 100000 == 0:
                    current_total = sum(len(v) for v in sampled_data.values())
                    self.logger.info(f"  Processed {line_num:,} records, sampled {current_total:,}")
                    
                    # Check if we have enough samples
                    if all(len(v) >= samples_per_class for v in sampled_data.values()):
                        break
        
        # Combine and balance samples
        all_samples = []
        for class_label, samples in sampled_data.items():
            # Take exactly samples_per_class from each class
            all_samples.extend(samples[:samples_per_class])
        
        # Shuffle the combined samples
        np.random.shuffle(all_samples)
        
        self.logger.info(f"Final sample size: {len(all_samples):,}")
        
        # Create DataFrame
        df = pd.DataFrame(all_samples, columns=self.columns)
        
        return df
    
    def engineer_features(self, df):
        """
        Perform feature engineering specific to rogue AP detection
        """
        self.logger.info("FEATURE ENGINEERING")
        self.logger.info("-" * 40)
        
        # Convert columns to numeric
        numeric_columns = [col for col in df.columns if col != 'class']
        for col in numeric_columns:
            df[col] = pd.to_numeric(df[col], errors='coerce')
        
        # Create engineered features
        engineered_df = pd.DataFrame()
        
        # 1. Time-based features
        if 'frame.time_delta' in df.columns:
            engineered_df['time_delta_mean'] = df['frame.time_delta'].rolling(window=10, min_periods=1).mean()
            engineered_df['time_delta_std'] = df['frame.time_delta'].rolling(window=10, min_periods=1).std()
            engineered_df['time_delta_raw'] = df['frame.time_delta']
        
        # 2. Signal strength features
        if 'radiotap.dbm_antsignal' in df.columns:
            engineered_df['signal_strength'] = df['radiotap.dbm_antsignal']
            engineered_df['signal_variance'] = df['radiotap.dbm_antsignal'].rolling(window=5, min_periods=1).var()
            
            # Detect sudden signal strength changes (possible rogue AP)
            engineered_df['signal_change'] = df['radiotap.dbm_antsignal'].diff().abs()
        
        # 3. Frame type distributions
        if 'wlan.fc.type' in df.columns:
            engineered_df['frame_type'] = df['wlan.fc.type']
            engineered_df['frame_subtype'] = df['wlan.fc.subtype']
            
            # Management frame ratio (high ratio might indicate rogue AP)
            engineered_df['is_mgmt_frame'] = (df['wlan.fc.type'] == 0).astype(int)
            engineered_df['mgmt_frame_ratio'] = engineered_df['is_mgmt_frame'].rolling(window=20, min_periods=1).mean()
        
        # 4. Retry and error patterns
        if 'wlan.fc.retry' in df.columns:
            engineered_df['retry_flag'] = df['wlan.fc.retry']
            engineered_df['retry_rate'] = df['wlan.fc.retry'].rolling(window=20, min_periods=1).mean()
        
        if 'radiotap.flags.badfcs' in df.columns:
            engineered_df['bad_fcs'] = df['radiotap.flags.badfcs']
            engineered_df['error_rate'] = df['radiotap.flags.badfcs'].rolling(window=20, min_periods=1).mean()
        
        # 5. Security indicators
        if 'wlan.fc.protected' in df.columns:
            engineered_df['is_encrypted'] = df['wlan.fc.protected']
        
        if 'wlan_mgt.fixed.capabilities.privacy' in df.columns:
            engineered_df['privacy_cap'] = df['wlan_mgt.fixed.capabilities.privacy']
        
        # 6. Sequence number analysis (detect spoofing)
        if 'wlan.seq' in df.columns:
            engineered_df['seq_number'] = df['wlan.seq']
            engineered_df['seq_diff'] = df['wlan.seq'].diff()
            engineered_df['seq_anomaly'] = (engineered_df['seq_diff'] < 0).astype(int)  # Backwards sequence
        
        # 7. Channel and frequency
        if 'radiotap.channel.freq' in df.columns:
            engineered_df['channel_freq'] = df['radiotap.channel.freq']
            
            # Detect channel hopping (suspicious behavior)
            engineered_df['channel_change'] = (df['radiotap.channel.freq'].diff() != 0).astype(int)
        
        # 8. Beacon interval (for APs)
        if 'wlan_mgt.fixed.beacon' in df.columns:
            engineered_df['beacon_interval'] = df['wlan_mgt.fixed.beacon']
            
            # Non-standard beacon intervals might indicate rogue AP
            engineered_df['beacon_anomaly'] = ((df['wlan_mgt.fixed.beacon'] < 50) | 
                                               (df['wlan_mgt.fixed.beacon'] > 200)).astype(int)
        
        # 9. Frame size patterns
        if 'frame.len' in df.columns:
            engineered_df['frame_length'] = df['frame.len']
            engineered_df['frame_len_mean'] = df['frame.len'].rolling(window=10, min_periods=1).mean()
            engineered_df['frame_len_std'] = df['frame.len'].rolling(window=10, min_periods=1).std()
        
        # 10. Power management
        if 'wlan.fc.pwrmgt' in df.columns:
            engineered_df['power_mgmt'] = df['wlan.fc.pwrmgt']
        
        # Add remaining important raw features
        for feature in self.important_features:
            if feature in df.columns and feature not in engineered_df.columns:
                engineered_df[feature] = df[feature]
        
        # Add target variable
        engineered_df['class'] = df['class']
        
        # Fill NaN values
        engineered_df = engineered_df.fillna(0)
        
        self.logger.info(f"Engineered features: {engineered_df.shape[1] - 1}")
        
        return engineered_df
    
    def create_binary_classification(self, df):
        """
        Convert multi-class to binary classification (Normal vs Rogue AP)
        """
        self.logger.info("Creating binary classification labels...")
        
        # Map classes to binary
        class_mapping = {
            'normal': 0,  # Normal traffic
            'flooding': 1,  # Attack - potential rogue AP DoS
            'injection': 1,  # Attack - malicious injection
            'impersonation': 1  # Attack - direct rogue AP
        }
        
        df['is_rogue'] = df['class'].map(lambda x: class_mapping.get(str(x).strip().lower(), 0))
        
        # Show distribution
        class_counts = df['is_rogue'].value_counts()
        self.logger.info("Binary class distribution:")
        self.logger.info(f"  Normal: {class_counts.get(0, 0):,} samples")
        self.logger.info(f"  Rogue/Attack: {class_counts.get(1, 0):,} samples")
        
        return df
    
    def select_best_features(self, X, y, k=50):
        """
        Select k best features using statistical tests
        """
        self.logger.info(f"Selecting {k} best features...")
        
        # Use f_classif for continuous features
        selector = SelectKBest(score_func=f_classif, k=min(k, X.shape[1]))
        X_selected = selector.fit_transform(X, y)
        
        # Get selected feature indices
        selected_indices = selector.get_support(indices=True)
        
        self.feature_selector = selector
        
        return X_selected, selected_indices
    
    def process_dataset(self, target_samples=500000):
        """
        Main processing pipeline
        """
        self.logger.info("=" * 60)
        self.logger.info("IMPROVED AWID-2 PROCESSING PIPELINE")
        self.logger.info("=" * 60)
        
        try:
            # Step 1: Load and sample data
            df = self.load_and_sample_data(target_samples)
            
            # Step 2: Engineer features
            engineered_df = self.engineer_features(df)
            
            # Step 3: Create binary classification
            final_df = self.create_binary_classification(engineered_df)
            
            # Step 4: Prepare for ML
            feature_cols = [col for col in final_df.columns if col not in ['class', 'is_rogue']]
            X = final_df[feature_cols].values
            y = final_df['is_rogue'].values
            
            # Step 5: Feature selection
            X_selected, selected_indices = self.select_best_features(X, y, k=50)
            selected_features = [feature_cols[i] for i in selected_indices]
            
            # Create final dataset with selected features
            final_features_df = pd.DataFrame(X_selected, columns=selected_features)
            final_features_df['is_rogue'] = y
            
            # Step 6: Save processed data
            output_file = self.output_dir / 'awid_processed_improved.csv'
            final_features_df.to_csv(output_file, index=False)
            self.logger.info(f"Saved processed data to: {output_file}")
            
            # Step 7: Save preprocessing objects
            with open(self.output_dir / 'feature_selector.pkl', 'wb') as f:
                pickle.dump(self.feature_selector, f)
            
            with open(self.output_dir / 'selected_features.pkl', 'wb') as f:
                pickle.dump(selected_features, f)
            
            # Step 8: Save metadata
            metadata = {
                'total_samples': len(final_features_df),
                'num_features': len(selected_features),
                'selected_features': selected_features,
                'class_distribution': {
                    'normal': int((y == 0).sum()),
                    'rogue_attack': int((y == 1).sum())
                },
                'feature_importance': {
                    feat: float(score) 
                    for feat, score in zip(selected_features, self.feature_selector.scores_[selected_indices])
                }
            }
            
            with open(self.output_dir / 'processing_metadata.json', 'w') as f:
                json.dump(metadata, f, indent=2)
            
            self.logger.info("=" * 60)
            self.logger.info("PROCESSING COMPLETE!")
            self.logger.info(f"Total samples: {len(final_features_df):,}")
            self.logger.info(f"Features selected: {len(selected_features)}")
            self.logger.info(f"Class balance: {metadata['class_distribution']}")
            self.logger.info("=" * 60)
            
            return final_features_df, metadata
            
        except Exception as e:
            self.logger.error(f"Processing failed: {str(e)}")
            raise

def main():
    """Main execution"""
    print("\nIMPROVED AWID-2 PROCESSOR")
    print("=" * 50)
    
    # Initialize processor
    processor = ImprovedAWIDProcessor("data/datasets/1", "data/processed")
    
    try:
        # Process dataset
        processed_df, metadata = processor.process_dataset(target_samples=500000)
        
        print("\n✅ Processing successful!")
        print(f"📊 Final shape: {processed_df.shape}")
        print(f"🎯 Top 10 features by importance:")
        
        # Sort features by importance
        feature_scores = metadata['feature_importance']
        sorted_features = sorted(feature_scores.items(), key=lambda x: x[1], reverse=True)
        
        for i, (feature, score) in enumerate(sorted_features[:10], 1):
            print(f"  {i}. {feature}: {score:.2f}")
        
        print(f"\n💾 Output saved to: data/processed/awid_processed_improved.csv")
        
        return True
        
    except Exception as e:
        print(f"\n❌ Processing failed: {str(e)}")
        return False

if __name__ == "__main__":
    success = main()
    exit(0 if success else 1)