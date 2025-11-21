#!/usr/bin/env python3
"""
AWID-2 Dataset Processor for Rogue AP Detection
Handles sampling, feature extraction, and class mapping
"""

import pandas as pd
import numpy as np
from pathlib import Path
import json
import logging
from sklearn.preprocessing import LabelEncoder
from collections import Counter
import sys

class AWIDProcessor:
    def __init__(self, input_file, output_dir="data/processed"):
        self.input_file = Path(input_file)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(exist_ok=True)
        
        # Setup logging
        logging.basicConfig(level=logging.INFO, 
                          format='%(asctime)s - %(levelname)s - %(message)s')
        self.logger = logging.getLogger(__name__)
        
        # AWID-2 specific configurations
        self.total_records = 1562958  # From investigation
        self.fields_per_record = 155
        
    def get_awid_column_names(self):
        """
        Generate column names for AWID-2 dataset
        Based on typical AWID structure - you may need to adjust
        """
        columns = [
            # Basic packet info
            'frame_number', 'frame_marked', 'frame_time_epoch', 'frame_time_delta',
            'frame_time_delta_displayed', 'frame_time_relative', 'frame_len', 
            'frame_cap_len', 'frame_protocols',
            
            # Radio/Physical layer
            'radiotap_version', 'radiotap_length', 'radiotap_present',
            'radiotap_flags', 'radiotap_datarate', 'radiotap_channel_freq',
            'radiotap_channel_flags', 'radiotap_dbm_antsignal', 'radiotap_antenna',
            
            # IEEE 802.11 MAC layer
            'wlan_fc_type', 'wlan_fc_subtype', 'wlan_flags', 'wlan_duration',
            'wlan_addr1', 'wlan_addr2', 'wlan_addr3', 'wlan_frag', 'wlan_seq',
            
            # Management frame specifics
            'wlan_fixed_timestamp', 'wlan_fixed_beacon_interval', 'wlan_fixed_capabilities',
            'wlan_tagged_ssid', 'wlan_tagged_supported_rates', 'wlan_tagged_channel',
            'wlan_tagged_tim', 'wlan_tagged_country', 'wlan_tagged_rsn',
            'wlan_tagged_vendor'
        ]
        
        # Fill remaining columns with generic names
        while len(columns) < self.fields_per_record:
            columns.append(f'field_{len(columns)}')
        
        return columns[:self.fields_per_record]
    
    def sample_records(self, target_samples=500000):
        """
        Stratified sampling from AWID dataset
        """
        self.logger.info(f"Starting sampling process for {target_samples} records...")
        
        # Calculate sampling rate
        sampling_rate = max(1, self.total_records // target_samples)
        self.logger.info(f"Using every {sampling_rate} record(s)")
        
        sampled_data = []
        class_distribution = Counter()
        
        with open(self.input_file, 'r', encoding='utf-8') as file:
            for line_num, line in enumerate(file):
                # Sample every Nth record
                if line_num % sampling_rate == 0:
                    try:
                        # Parse the line
                        fields = line.strip().split(',')
                        
                        if len(fields) == self.fields_per_record:
                            sampled_data.append(fields)
                            
                            # Track class distribution (assuming last field is class)
                            class_label = fields[-1].strip().lower()
                            class_distribution[class_label] += 1
                            
                            if len(sampled_data) >= target_samples:
                                break
                                
                        if line_num % 50000 == 0:
                            self.logger.info(f"Processed {line_num:,} lines, sampled {len(sampled_data):,}")
                            
                    except Exception as e:
                        self.logger.warning(f"Error processing line {line_num}: {e}")
                        continue
        
        self.logger.info(f"Sampling complete: {len(sampled_data)} records")
        self.logger.info(f"Class distribution: {dict(class_distribution)}")
        
        return sampled_data, class_distribution
    
    def extract_rogue_ap_features(self, data):
        """
        Extract features relevant for rogue AP detection from AWID data
        """
        self.logger.info("Extracting rogue AP relevant features...")
        
        # Convert to DataFrame
        columns = self.get_awid_column_names()
        df = pd.DataFrame(data, columns=columns)
        
        # Convert numeric columns
        numeric_columns = ['frame_time_epoch', 'frame_time_delta', 'frame_len', 
                         'radiotap_datarate', 'radiotap_channel_freq', 'radiotap_dbm_antsignal']
        
        for col in numeric_columns:
            if col in df.columns:
                df[col] = pd.to_numeric(df[col], errors='coerce')
        
        # Feature Engineering for Rogue AP Detection
        features_df = pd.DataFrame()
        
        try:
            # Time-based features
            if 'frame_time_epoch' in df.columns:
                features_df['timestamp'] = df['frame_time_epoch']
                features_df['time_delta'] = df.get('frame_time_delta', 0)
            
            # Signal strength features
            if 'radiotap_dbm_antsignal' in df.columns:
                features_df['signal_strength'] = df['radiotap_dbm_antsignal']
            
            # Channel and frequency
            if 'radiotap_channel_freq' in df.columns:
                features_df['channel_freq'] = df['radiotap_channel_freq']
            
            # Frame characteristics
            if 'frame_len' in df.columns:
                features_df['frame_length'] = df['frame_len']
                
            if 'wlan_fc_type' in df.columns:
                features_df['frame_type'] = df['wlan_fc_type']
                
            if 'wlan_fc_subtype' in df.columns:
                features_df['frame_subtype'] = df['wlan_fc_subtype']
            
            # MAC address features (encoded for privacy)
            mac_columns = ['wlan_addr1', 'wlan_addr2', 'wlan_addr3']
            for i, mac_col in enumerate(mac_columns):
                if mac_col in df.columns:
                    # Create hash-based features instead of raw MACs
                    features_df[f'mac_{i}_hash'] = df[mac_col].astype(str).apply(
                        lambda x: hash(x) % 10000 if x != 'nan' else 0
                    )
            
            # Statistical features
            features_df['data_rate'] = df.get('radiotap_datarate', 0)
            
            # Class label mapping for rogue AP detection
            if 'field_154' in df.columns:  # Assuming last field is class
                class_mapping = {
                    'normal': 0,
                    'flooding': 1,  # Can indicate rogue AP DoS
                    'injection': 1,  # Malicious injection by rogue AP
                    'impersonation': 1  # Direct rogue AP behavior
                }
                
                features_df['is_rogue'] = df['field_154'].map(
                    lambda x: class_mapping.get(str(x).strip().lower(), 0)
                )
            
            # Fill missing values
            features_df = features_df.fillna(0)
            
            self.logger.info(f"Feature extraction complete: {features_df.shape}")
            return features_df
            
        except Exception as e:
            self.logger.error(f"Error in feature extraction: {e}")
            return pd.DataFrame()
    
    def process_dataset(self, target_samples=500000):
        """
        Main processing pipeline
        """
        self.logger.info("Starting AWID dataset processing for rogue AP detection...")
        
        # Step 1: Sample the data
        sampled_data, class_dist = self.sample_records(target_samples)
        
        if not sampled_data:
            self.logger.error("No data sampled successfully")
            return None
        
        # Step 2: Extract features
        features_df = self.extract_rogue_ap_features(sampled_data)
        
        if features_df.empty:
            self.logger.error("Feature extraction failed")
            return None
        
        # Step 3: Save processed data
        output_file = self.output_dir / 'awid_processed_rogue_ap.csv'
        features_df.to_csv(output_file, index=False)
        self.logger.info(f"Processed dataset saved to: {output_file}")
        
        # Step 4: Save metadata
        metadata = {
            'total_original_records': self.total_records,
            'sampled_records': len(sampled_data),
            'final_features': features_df.shape[1],
            'class_distribution': dict(class_dist),
            'feature_columns': list(features_df.columns),
            'rogue_ap_mapping': {
                'normal': 0,
                'attacks': 1  # flooding, injection, impersonation
            }
        }
        
        metadata_file = self.output_dir / 'awid_metadata.json'
        with open(metadata_file, 'w') as f:
            json.dump(metadata, f, indent=2)
        
        self.logger.info(f"Metadata saved to: {metadata_file}")
        self.logger.info(f"Processing complete!")
        
        return features_df, metadata

# Usage
if __name__ == "__main__":
    # Initialize processor
    processor = AWIDProcessor("data/datasets/1", "data/processed")
    
    try:
        # Process the dataset
        processed_df, metadata = processor.process_dataset(target_samples=500000)
        
        if processed_df is not None:
            print(f"\n✅ Successfully processed AWID dataset!")
            print(f"📊 Final dataset shape: {processed_df.shape}")
            print(f"🎯 Features for rogue AP detection: {list(processed_df.columns)}")
            print(f"📈 Class distribution: {metadata['class_distribution']}")
            print(f"💾 Saved to: data/processed/awid_processed_rogue_ap.csv")
        else:
            print("❌ Processing failed")
            
    except Exception as e:
        print(f"❌ Error: {e}")
        sys.exit(1)