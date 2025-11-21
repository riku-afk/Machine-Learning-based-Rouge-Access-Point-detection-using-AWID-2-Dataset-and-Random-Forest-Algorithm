import json
import csv
import os
import glob

def extract_field_value(layers, field_path):
    """
    Extract field value from tshark JSON layers structure.
    The JSON has a specific structure where fields are nested under category layers.
    """
    if not layers:
        return "?"
    
    # Split the field path into parts
    parts = field_path.split('.')
    
    # Determine the main category (frame, radiotap, wlan, wlan_mgt, etc.)
    category = parts[0]
    
    # Special case for wlan_mgt - it's under wlan in the JSON
    if category == 'wlan_mgt':
        if 'wlan.mgt' in layers:
            category_data = layers['wlan.mgt']
        elif 'wlan_mgt' in layers:
            category_data = layers['wlan_mgt']
        else:
            return "?"
    elif category == 'data':
        # data.len might be under a data layer or calculated differently
        if 'data' in layers:
            category_data = layers['data']
        else:
            return "?"
    else:
        # Get the category data
        if category not in layers:
            return "?"
        category_data = layers[category]
    
    # Now we need to find the specific field within the category
    # The field name in the JSON uses dots as actual characters
    field_name = '.'.join(parts)
    
    # Try direct access first
    if field_name in category_data:
        return category_data[field_name]
    
    # Try without the category prefix
    field_name_short = '.'.join(parts[1:]) if len(parts) > 1 else parts[0]
    if field_name_short in category_data:
        return category_data[field_name_short]
    
    # Handle nested structures (like present.word_tree, flags_tree, etc.)
    # These contain the individual flag values
    if len(parts) >= 3:
        # Look for tree structures
        # For example: radiotap.present.tsft might be in radiotap.present.word_tree
        potential_trees = [
            '.'.join(parts[:2]) + '.word_tree',
            '.'.join(parts[:2]) + '_tree',
            parts[1] + '_tree' if len(parts) > 1 else None,
            '.'.join(parts[1:-1]) + '_tree' if len(parts) > 2 else None,
        ]
        
        for tree_name in potential_trees:
            if tree_name and tree_name in category_data:
                tree_data = category_data[tree_name]
                # Try to find the leaf value
                leaf_name = field_name  # Full path
                if leaf_name in tree_data:
                    return tree_data[leaf_name]
                # Try without category prefix
                leaf_name = '.'.join(parts[1:])
                if leaf_name in tree_data:
                    return tree_data[leaf_name]
                # Try just the last part
                leaf_name = parts[-1]
                if leaf_name in tree_data:
                    return tree_data[leaf_name]
                # Try the full original path
                if field_path in tree_data:
                    return tree_data[field_path]
    
    # Handle special nested cases
    if 'radiotap.channel' in field_path:
        # These are under radiotap.channel.flags_tree
        if 'radiotap.channel.flags_tree' in category_data:
            flags_tree = category_data['radiotap.channel.flags_tree']
            # Try different variations
            for variant in [field_path, '.'.join(parts[1:]), '.'.join(parts[2:])]:
                if variant in flags_tree:
                    return flags_tree[variant]
    
    if 'radiotap.flags' in field_path and 'radiotap.flags_tree' in category_data:
        flags_tree = category_data['radiotap.flags_tree']
        for variant in [field_path, '.'.join(parts[1:]), '.'.join(parts[2:])]:
            if variant in flags_tree:
                return flags_tree[variant]
    
    if 'wlan.fc' in field_path or 'wlan.flags' in field_path:
        # These might be under wlan.fc_tree or wlan.flags_tree
        if 'wlan.fc_tree' in category_data:
            fc_tree = category_data['wlan.fc_tree']
            for variant in [field_path, '.'.join(parts[1:]), '.'.join(parts[2:])]:
                if variant in fc_tree:
                    return fc_tree[variant]
        if 'wlan.flags_tree' in category_data:
            flags_tree = category_data['wlan.flags_tree']
            for variant in [field_path, '.'.join(parts[1:]), '.'.join(parts[2:])]:
                if variant in flags_tree:
                    return flags_tree[variant]
    
    if 'wlan.qos' in field_path and 'wlan.qos_tree' in category_data:
        qos_tree = category_data['wlan.qos_tree']
        for variant in [field_path, '.'.join(parts[1:]), '.'.join(parts[2:])]:
            if variant in qos_tree:
                return qos_tree[variant]
    
    # If we still haven't found it, return ?
    return "?"

def convert_value(value):
    """Convert value to AWID-2 compatible format."""
    if value == "?":
        return "?"
    if value is None or value == "":
        return "?"
    
    # Handle different value types
    if isinstance(value, bool):
        return "1" if value else "0"
    
    if isinstance(value, str):
        # Convert string booleans
        if value.lower() == "true":
            return "1"
        if value.lower() == "false":
            return "0"
        
        # Handle hex values - convert to decimal
        if value.startswith("0x"):
            try:
                # Extract just the hex value
                hex_val = value.split()[0]  # In case there's extra text
                return str(int(hex_val, 16))
            except:
                pass
        
        # Handle MAC addresses - keep as is or convert to a numeric representation
        if ':' in value and len(value) == 17:  # MAC address format
            # For now, keep MAC addresses as strings
            # You might want to convert these to numeric values
            return value
        
        # Handle numeric strings
        try:
            # Try to parse as float/int
            if '.' in value:
                return str(float(value))
            else:
                return str(int(value))
        except:
            pass
    
    return str(value)

def parse_packets_from_json(file_path):
    """Parse packets from various JSON formats."""
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
    except UnicodeDecodeError:
        # Fallback to latin-1 which accepts all byte values
        with open(file_path, 'r', encoding='latin-1') as f:
            content = f.read()
    
    packets = []
    
    # Try to parse as regular JSON array
    try:
        data = json.loads(content)
        if isinstance(data, list):
            packets = data
        elif isinstance(data, dict):
            if '_source' in data:
                packets = [data]
            elif 'packets' in data:
                packets = data['packets']
            else:
                packets = [data]
        return packets
    except json.JSONDecodeError:
        pass
    
    # Try to parse as newline-delimited JSON
    for line in content.strip().split('\n'):
        line = line.strip()
        if not line:
            continue
        if line.startswith(','):  # Handle JSON array formatting
            line = line[1:].strip()
        try:
            pkt = json.loads(line)
            packets.append(pkt)
        except:
            continue
    
    return packets

# Main conversion
print("="*60)
print("PCAP JSON to AWID-2 CSV Converter")
print("="*60)

print("\nLoading column names...")
with open("col_names.txt") as f:
    columns = [line.strip() for line in f.readlines()]

# columns.append("class")
print(f"Total columns: {len(columns)}")

# Load all JSON files from data/captured_packets/
json_dir = "data/captured_packets/"
json_files = glob.glob(os.path.join(json_dir, "*.json"))

if not json_files:
    print(f"ERROR: No JSON files found in {json_dir}")
    exit(1)

print(f"\nFound {len(json_files)} JSON files in {json_dir}")
print("-" * 40)

# Load packets from all JSON files
all_packets = []
for json_file in json_files:
    print(f"Loading {os.path.basename(json_file)}...")
    file_packets = parse_packets_from_json(json_file)
    print(f"  ✓ Loaded {len(file_packets)} packets")
    all_packets.extend(file_packets)

packets = all_packets
print("-" * 40)
print(f"Total packets loaded: {len(packets)}")

if len(packets) == 0:
    print("ERROR: No packets loaded from any files.")
    exit(1)

# Examine the first packet structure
print("\nExamining packet structure...")
first_packet = packets[0]
if '_source' in first_packet:
    print("Format: Elasticsearch")
    sample_layers = first_packet['_source'].get('layers', {})
else:
    print("Format: Direct")
    sample_layers = first_packet.get('layers', {})

print(f"Available layers: {list(sample_layers.keys())}")

# Write CSV
print("\n" + "="*60)
print("Converting to CSV...")
print("="*60)

output_file = "captured_packets.csv"
with open(output_file, "w", newline="") as f:
    writer = csv.writer(f)
    writer.writerow(columns)
    
    rows_written = 0
    for idx, pkt in enumerate(packets):
        # Extract layers from packet
        if '_source' in pkt:
            layers = pkt['_source'].get('layers', {})
        else:
            layers = pkt.get('layers', {})
        
        if not layers:
            print(f"Warning: Packet {idx} has no layers")
            continue
        
        row = []
        
        # Debug: For first packet, show some extracted values
        if idx == 0:
            print("\nSample field extraction for first packet:")
            test_fields = [
                'frame.len',
                'frame.time_epoch', 
                'radiotap.version',
                'radiotap.dbm_antsignal',
                'wlan.fc.type',
                'wlan.sa',
                'wlan.da'
            ]
            for tf in test_fields:
                val = extract_field_value(layers, tf)
                if val != "?":
                    print(f"  {tf}: {val}")
        
        # Extract each field
        for col in columns[:-1]:
            value = extract_field_value(layers, col)
            converted = convert_value(value)
            row.append(converted)
        
        # Add class placeholder
        row.append("?")
        
        writer.writerow(row)
        rows_written += 1
        
        if (idx + 1) % 100 == 0:
            print(f"  Processed {idx + 1} packets...")

print(f"\n✓ Conversion complete!")
print(f"  Output file: {output_file}")
print(f"  Total rows: {rows_written} (plus header)")

# Validate output
print("\n" + "="*60)
print("Validating Output...")
print("="*60)

with open(output_file, "r") as f:
    reader = csv.reader(f)
    header = next(reader)
    
    # Check first few rows
    sample_rows = []
    for i in range(min(5, rows_written)):
        try:
            sample_rows.append(next(reader))
        except StopIteration:
            break
    
    print(f"\nField population statistics (first {len(sample_rows)} rows):")
    for i, row in enumerate(sample_rows):
        non_missing = sum(1 for v in row if v != "?")
        print(f"  Row {i+1}: {non_missing}/{len(row)} fields populated ({non_missing/len(row)*100:.1f}%)")
    
    # Show which columns have values in first row
    if sample_rows:
        print("\nSample populated fields from first row:")
        populated_fields = []
        for col, val in zip(header, sample_rows[0]):
            if val != "?":
                populated_fields.append(f"{col}: {val[:20]}..." if len(val) > 20 else f"{col}: {val}")
        
        for i, field in enumerate(populated_fields[:15]):  # Show first 15
            print(f"  {field}")
        
        if len(populated_fields) > 15:
            print(f"  ... and {len(populated_fields) - 15} more fields")

print("\n" + "="*60)
print("Conversion Summary")
print("="*60)
print(f"✓ Successfully processed {len(json_files)} JSON files")
print(f"✓ Combined {len(packets)} packets into single CSV")
print(f"✓ Output saved to: {output_file}")
print("\nReady for attack detection with your trained model!")