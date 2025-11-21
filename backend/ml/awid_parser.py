#!/usr/bin/env python3
"""
AWID-2 Dataset Parser - Investigation and Parsing Tool
For raw AWID-CLS-R-TRN dataset file parsing
"""

import os
import sys
import struct
import re
from pathlib import Path

class AWIDParser:
    def __init__(self, file_path):
        self.file_path = Path(file_path)
        self.file_size = self.file_path.stat().st_size
        print(f"File size: {self.file_size:,} bytes ({self.file_size/1024/1024:.1f} MB)")
    
    def investigate_format(self, preview_bytes=2000):
        """
        Investigate the file format by examining the first few bytes
        """
        print("🔍 INVESTIGATING FILE FORMAT...")
        print("=" * 50)
        
        with open(self.file_path, 'rb') as f:
            # Read first chunk as bytes
            raw_data = f.read(preview_bytes)
            
            # Test 1: Check if it's text-based
            try:
                text_data = raw_data.decode('utf-8')
                print("✅ File appears to be UTF-8 text")
                self._analyze_text_format(text_data)
                return 'text'
            except UnicodeDecodeError:
                print("❌ Not UTF-8 text")
            
            # Test 2: Check if it's ASCII
            try:
                text_data = raw_data.decode('ascii')
                print("✅ File appears to be ASCII text")
                self._analyze_text_format(text_data)
                return 'ascii'
            except UnicodeDecodeError:
                print("❌ Not ASCII text")
            
            # Test 3: Binary format analysis
            print("🔍 Analyzing as binary format...")
            self._analyze_binary_format(raw_data)
            return 'binary'
    
    def _analyze_text_format(self, text_sample):
        """Analyze text-based format patterns"""
        print("\n📄 TEXT FORMAT ANALYSIS:")
        print("-" * 30)
        
        # Show first few lines
        lines = text_sample.split('\n')[:10]
        for i, line in enumerate(lines, 1):
            if line.strip():
                print(f"Line {i}: {line[:100]}{'...' if len(line) > 100 else ''}")
        
        # Detect delimiters
        if lines:
            sample_line = lines[0] if lines[0].strip() else (lines[1] if len(lines) > 1 else "")
            delimiters = [',', '\t', ' ', ';', '|']
            for delim in delimiters:
                if delim in sample_line:
                    count = sample_line.count(delim)
                    print(f"  - Found '{delim}' delimiter: {count} occurrences")
        
        # Check for common network data patterns
        patterns = {
            'IP addresses': r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b',
            'MAC addresses': r'\b([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})\b',
            'Timestamps': r'\d{4}-\d{2}-\d{2}|\d{10}|\d{13}',
            'Attack labels': r'(?i)(normal|attack|flooding|injection|impersonation)'
        }
        
        for pattern_name, regex in patterns.items():
            matches = re.findall(regex, text_sample)
            if matches:
                print(f"  - {pattern_name}: Found {len(matches)} matches")
                if len(matches) <= 3:
                    print(f"    Examples: {matches}")
    
    def _analyze_binary_format(self, binary_sample):
        """Analyze binary format patterns"""
        print("\n💾 BINARY FORMAT ANALYSIS:")
        print("-" * 30)
        
        # Show hex dump of first 200 bytes
        print("Hex dump (first 200 bytes):")
        for i in range(0, min(200, len(binary_sample)), 16):
            hex_part = ' '.join(f'{b:02x}' for b in binary_sample[i:i+16])
            ascii_part = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in binary_sample[i:i+16])
            print(f"{i:04x}: {hex_part:<48} {ascii_part}")
        
        # Check for common binary patterns
        print(f"\nBinary pattern analysis:")
        print(f"  - Null bytes: {binary_sample.count(0)}")
        print(f"  - Non-printable chars: {sum(1 for b in binary_sample if b < 32 or b > 126)}")
        print(f"  - Potential record separators (0x0A): {binary_sample.count(0x0A)}")
        print(f"  - Potential field separators (0x09): {binary_sample.count(0x09)}")
    
    def parse_sample_records(self, num_records=10):
        """
        Parse a sample of records to understand the structure
        """
        print(f"\n📊 PARSING SAMPLE RECORDS ({num_records}):")
        print("=" * 50)
        
        records = []
        
        with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for i in range(num_records):
                line = f.readline()
                if not line:
                    break
                
                # Clean and split the line
                cleaned = line.strip()
                if cleaned:
                    # Try different delimiters
                    for delimiter in [',', '\t', ' ', ';']:
                        fields = cleaned.split(delimiter)
                        if len(fields) > 1:
                            records.append({
                                'line_num': i + 1,
                                'delimiter': repr(delimiter),
                                'field_count': len(fields),
                                'fields': fields[:5],  # First 5 fields
                                'sample': cleaned[:100]
                            })
                            break
        
        # Display parsed records
        if records:
            print(f"Successfully parsed {len(records)} records:")
            for record in records:
                print(f"  Line {record['line_num']}: {record['field_count']} fields "
                      f"(delimiter: {record['delimiter']})")
                print(f"    Sample: {record['sample']}")
                print(f"    Fields: {record['fields']}")
                print()
        else:
            print("⚠️  Could not parse any records successfully")
    
    def estimate_structure(self):
        """
        Estimate the full dataset structure
        """
        print("\n📈 DATASET STRUCTURE ESTIMATION:")
        print("=" * 50)
        
        line_count = 0
        field_counts = {}
        sample_delimiters = {}
        
        with open(self.file_path, 'r', encoding='utf-8', errors='ignore') as f:
            for i, line in enumerate(f):
                if i >= 1000:  # Sample first 1000 lines
                    break
                
                line_count += 1
                cleaned = line.strip()
                
                if cleaned:
                    # Count fields with different delimiters
                    for delim in [',', '\t', ' ']:
                        field_count = len(cleaned.split(delim))
                        if delim not in field_counts:
                            field_counts[delim] = {}
                        field_counts[delim][field_count] = field_counts[delim].get(field_count, 0) + 1
        
        print(f"Analyzed first {line_count} lines:")
        for delim, counts in field_counts.items():
            most_common = max(counts.items(), key=lambda x: x[1])
            print(f"  Delimiter {repr(delim)}: Most common field count = {most_common[0]} "
                  f"(appears in {most_common[1]} lines)")
        
        # Estimate total records
        total_lines = sum(1 for _ in open(self.file_path, 'r', encoding='utf-8', errors='ignore'))
        print(f"\nTotal estimated records: {total_lines:,}")
        print(f"For 500k sample: use every {total_lines // 500000} lines" if total_lines > 500000 else "Can use entire dataset")

# Usage example
if __name__ == "__main__":
    # Initialize parser
    file_path = "data/datasets/1"  # Your AWID file path
    
    if not os.path.exists(file_path):
        print(f"❌ File not found: {file_path}")
        print("Please update the file_path variable with the correct path")
        sys.exit(1)
    
    # Create parser and investigate
    parser = AWIDParser(file_path)
    
    # Step 1: Investigate format
    file_format = parser.investigate_format()
    
    # Step 2: Parse sample records
    parser.parse_sample_records(10)
    
    # Step 3: Estimate structure
    parser.estimate_structure()
    
    print("\n✅ Investigation complete!")
    print("Next steps:")
    print("1. Review the format analysis above")
    print("2. Identify the correct delimiter and field structure") 
    print("3. Create a proper CSV parser based on findings")
    print("4. Implement stratified sampling for 500k records")