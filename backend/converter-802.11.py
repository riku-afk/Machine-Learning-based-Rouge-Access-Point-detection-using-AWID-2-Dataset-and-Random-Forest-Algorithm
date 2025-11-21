import json
import csv
import os
import glob

def extract_field_value(layers, field_path):
    """
    Enhanced extraction that handles AWID-2 column names and your JSON structure.
    """
    if not layers:
        return "?"
    
    parts = field_path.split('.')
    
    # Handle special cases first
    
    # 1. FRAME FIELDS - direct access
    if parts[0] == 'frame':
        if 'frame' not in layers:
            return "?"
        frame_data = layers['frame']
        field_name = '.'.join(parts)
        return frame_data.get(field_name, "?")
    
    # 2. RADIOTAP PRESENT FLAGS - nested in word_tree
    if len(parts) >= 3 and parts[0] == 'radiotap' and parts[1] == 'present':
        if 'radiotap' not in layers:
            return "?"
        radiotap_data = layers['radiotap']
        
        # Path: radiotap.present.word_tree.radiotap.present.X
        if 'radiotap.present' in radiotap_data:
            present_data = radiotap_data['radiotap.present']
            if 'radiotap.present.word_tree' in present_data:
                word_tree = present_data['radiotap.present.word_tree']
                full_field = '.'.join(parts)
                return word_tree.get(full_field, "?")
        return "?"
    
    # 3. RADIOTAP FLAGS - nested in flags_tree
    if len(parts) >= 3 and parts[0] == 'radiotap' and parts[1] == 'flags':
        if 'radiotap' not in layers:
            return "?"
        radiotap_data = layers['radiotap']
        
        if 'radiotap.flags_tree' in radiotap_data:
            flags_tree = radiotap_data['radiotap.flags_tree']
            full_field = '.'.join(parts)
            return flags_tree.get(full_field, "?")
        return "?"
    
    # 4. RADIOTAP CHANNEL TYPE - nested in channel flags_tree
    if len(parts) >= 4 and parts[0] == 'radiotap' and parts[1] == 'channel' and parts[2] == 'type':
        if 'radiotap' not in layers:
            return "?"
        radiotap_data = layers['radiotap']
        
        # Try xchannel.flags_tree structure (from your JSON)
        if 'radiotap.xchannel.flags_tree' in radiotap_data:
            flags_tree = radiotap_data['radiotap.xchannel.flags_tree']
            # Map column names to actual JSON field names
            field_map = {
                'radiotap.channel.type.turbo': 'radiotap.xchannel.flags.turbo',
                'radiotap.channel.type.cck': 'radiotap.xchannel.flags.cck',
                'radiotap.channel.type.ofdm': 'radiotap.xchannel.flags.ofdm',
                'radiotap.channel.type.2ghz': 'radiotap.xchannel.flags.2ghz',
                'radiotap.channel.type.5ghz': 'radiotap.xchannel.flags.5ghz',
                'radiotap.channel.type.passive': 'radiotap.channel.xtype.passive',
                'radiotap.channel.type.dynamic': 'radiotap.xchannel.flags.dynamic',
                'radiotap.channel.type.gfsk': 'radiotap.xchannel.flags.gfsk',
                'radiotap.channel.type.gsm': 'radiotap.xchannel.flags.gsm',
                'radiotap.channel.type.sturbo': 'radiotap.xchannel.flags.sturbo',
                'radiotap.channel.type.half': 'radiotap.xchannel.flags.half',
                'radiotap.channel.type.quarter': 'radiotap.xchannel.flags.quarter',
            }
            full_field = '.'.join(parts)
            mapped_field = field_map.get(full_field)
            if mapped_field and mapped_field in flags_tree:
                return flags_tree[mapped_field]
        return "?"
    
    # 5. RADIOTAP CHANNEL FREQ - direct field
    if field_path == 'radiotap.channel.freq':
        if 'radiotap' not in layers:
            return "?"
        radiotap_data = layers['radiotap']
        # In your JSON it's radiotap.xchannel.freq
        return radiotap_data.get('radiotap.xchannel.freq', "?")
    
    # 6. RADIOTAP OTHER FIELDS - direct access
    if parts[0] == 'radiotap' and len(parts) == 2:
        if 'radiotap' not in layers:
            return "?"
        radiotap_data = layers['radiotap']
        full_field = '.'.join(parts)
        return radiotap_data.get(full_field, "?")
    
    # 7. WLAN FC TYPE_SUBTYPE - direct field (MOVED HERE - CRITICAL FIX)
    if field_path == 'wlan.fc.type_subtype':
        if 'wlan' not in layers:
            return "?"
        wlan_data = layers['wlan']
        return wlan_data.get('wlan.fc.type_subtype', "?")
    
    # 8. WLAN FC FIELDS - nested in fc_tree
    if len(parts) >= 3 and parts[0] == 'wlan' and parts[1] == 'fc':
        if 'wlan' not in layers:
            return "?"
        wlan_data = layers['wlan']
        
        if 'wlan.fc_tree' in wlan_data:
            fc_tree = wlan_data['wlan.fc_tree']
            full_field = '.'.join(parts)
            
            # Handle nested flags
            if parts[2] in ['frag', 'retry', 'pwrmgt', 'moredata', 'protected', 'order', 'ds', 'tods', 'fromds']:
                if 'wlan.flags_tree' in fc_tree:
                    flags_tree = fc_tree['wlan.flags_tree']
                    return flags_tree.get(full_field, "?")
            
            return fc_tree.get(full_field, "?")
        return "?"
    
    # 9. WLAN SIMPLE FIELDS - direct access
    if parts[0] == 'wlan' and len(parts) == 2:
        if 'wlan' not in layers:
            return "?"
        wlan_data = layers['wlan']
        full_field = '.'.join(parts)
        return wlan_data.get(full_field, "?")
    
    # 10. WLAN_MGT FIELDS - map to wlan.mgt structure
    if parts[0] == 'wlan_mgt':
        if 'wlan.mgt' not in layers:
            return "?"
        mgt_data = layers['wlan.mgt']
        
        # Handle fixed fields
        if parts[1] == 'fixed':
            if 'wlan.fixed.all' not in mgt_data:
                return "?"
            fixed_data = mgt_data['wlan.fixed.all']
            
            # Capabilities are in capabilities_tree
            if len(parts) >= 3 and parts[2] == 'capabilities':
                if 'wlan.fixed.capabilities_tree' in fixed_data:
                    cap_tree = fixed_data['wlan.fixed.capabilities_tree']
                    full_field = '.'.join(['wlan'] + parts[1:])
                    return cap_tree.get(full_field, "?")
                return "?"
            
            # Other fixed fields
            full_field = '.'.join(['wlan'] + parts[1:])
            return fixed_data.get(full_field, "?")
        
        # Handle tagged fields (SSID, channel, TIM, RSN, etc.)
        if 'wlan.tagged.all' in mgt_data:
            tagged_data = mgt_data['wlan.tagged.all']
            
            # SSID
            if parts[1] == 'ssid':
                if 'wlan.tag' in tagged_data:
                    # Could be single tag or list of tags
                    tags = tagged_data['wlan.tag']
                    if isinstance(tags, dict):
                        tags = [tags]
                    for tag in tags:
                        if tag.get('wlan.tag.number') == '0':
                            return tag.get('wlan.ssid', "?")
                return "?"
            
            # DS Current Channel
            if parts[1] == 'ds' and len(parts) == 3:
                if 'wlan.tag' in tagged_data:
                    tags = tagged_data['wlan.tag']
                    if isinstance(tags, dict):
                        tags = [tags]
                    for tag in tags:
                        if tag.get('wlan.tag.number') == '3':
                            full_field = '.'.join(['wlan'] + parts[1:])
                            return tag.get(full_field, "?")
                return "?"
            
            # TIM fields
            if parts[1] == 'tim':
                if 'wlan.tag' in tagged_data:
                    tags = tagged_data['wlan.tag']
                    if isinstance(tags, dict):
                        tags = [tags]
                    for tag in tags:
                        if tag.get('wlan.tag.number') == '5':
                            # TIM bmapctl fields are in bmapctl_tree
                            if len(parts) >= 3 and parts[2] == 'bmapctl':
                                if 'wlan.tim.bmapctl_tree' in tag:
                                    bmapctl_tree = tag['wlan.tim.bmapctl_tree']
                                    full_field = '.'.join(['wlan'] + parts[1:])
                                    return bmapctl_tree.get(full_field, "?")
                            else:
                                full_field = '.'.join(['wlan'] + parts[1:])
                                return tag.get(full_field, "?")
                return "?"
            
            # RSN fields
            if parts[1] == 'rsn':
                if 'wlan.tag' in tagged_data:
                    tags = tagged_data['wlan.tag']
                    if isinstance(tags, dict):
                        tags = [tags]
                    for tag in tags:
                        if tag.get('wlan.tag.number') == '48':  # RSN tag
                            # Navigate RSN structure
                            full_field = '.'.join(['wlan'] + parts[1:])
                            return tag.get(full_field, "?")
                return "?"
            
            # Country info
            if parts[1] == 'country_info':
                if 'wlan.tag' in tagged_data:
                    tags = tagged_data['wlan.tag']
                    if isinstance(tags, dict):
                        tags = [tags]
                    for tag in tags:
                        if tag.get('wlan.tag.number') == '7':
                            full_field = '.'.join(['wlan'] + parts[1:])
                            return tag.get(full_field, "?")
                return "?"
        
        return "?"
    
    # 11. WLAN QOS FIELDS - direct access
    if parts[0] == 'wlan' and parts[1] == 'qos':
        if 'wlan' not in layers:
            return "?"
        wlan_data = layers['wlan']
        full_field = '.'.join(parts)
        return wlan_data.get(full_field, "?")
    
    # 12. WEP/TKIP/CCMP FIELDS
    if parts[0] == 'wlan' and parts[1] in ['wep', 'tkip', 'ccmp']:
        if 'wlan' not in layers:
            return "?"
        wlan_data = layers['wlan']
        full_field = '.'.join(parts)
        return wlan_data.get(full_field, "?")
    
    # 13. DATA LENGTH
    if field_path == 'data.len':
        if 'data' in layers:
            data_layer = layers['data']
            return data_layer.get('data.len', "?")
        return "?"
    
    # 14. WLAN RADIO (if present)
    if parts[0] == 'wlan_radio':
        if 'wlan_radio' not in layers:
            return "?"
        radio_data = layers['wlan_radio']
        full_field = '.'.join(parts)
        return radio_data.get(full_field, "?")
    
    # Default: not found
    return "?"

def convert_value(value):
    """Convert value to AWID-2 compatible format."""
    if value == "?":
        return "?"
    if value is None or value == "":
        return "?"
    
    # Handle booleans
    if isinstance(value, bool):
        return "1" if value else "0"
    
    if isinstance(value, str):
        # String booleans
        if value.lower() == "true":
            return "1"
        if value.lower() == "false":
            return "0"
        
        # Hex values - convert to decimal
        if value.startswith("0x"):
            try:
                hex_val = value.split()[0]
                return str(int(hex_val, 16))
            except:
                return value
        
        # MAC addresses - keep as is
        if ':' in value and len(value) == 17:
            return value
        
        # Numeric strings
        try:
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
        with open(file_path, 'r', encoding='latin-1') as f:
            content = f.read()
    
    packets = []
    
    # Try regular JSON array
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
    
    # Try newline-delimited JSON
    for line in content.strip().split('\n'):
        line = line.strip()
        if not line or line == ',':
            continue
        if line.startswith(','):
            line = line[1:].strip()
        if line.endswith(','):
            line = line[:-1].strip()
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

print(f"Total columns: {len(columns)}")

# Load JSON files
json_dir = "data/captured_packets/802.11"
json_files = glob.glob(os.path.join(json_dir, "*.json"))

if not json_files:
    print(f"ERROR: No JSON files found in {json_dir}")
    exit(1)

print(f"\nFound {len(json_files)} JSON files")
print("-" * 40)

# Load all packets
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
    print("ERROR: No packets loaded")
    exit(1)

# Examine structure
first_packet = packets[0]
if '_source' in first_packet:
    sample_layers = first_packet['_source'].get('layers', {})
else:
    sample_layers = first_packet.get('layers', {})

print(f"\nAvailable layers: {list(sample_layers.keys())}")

# Write CSV
print("\n" + "="*60)
print("Converting to CSV...")
print("="*60)

output_file = "pcap_capture.csv"
with open(output_file, "w", newline="", encoding='utf-8') as f:
    writer = csv.writer(f)
    writer.writerow(columns)
    
    rows_written = 0
    field_stats = {col: 0 for col in columns[:-1]}
    
    for idx, pkt in enumerate(packets):
        # Extract layers
        if '_source' in pkt:
            layers = pkt['_source'].get('layers', {})
        else:
            layers = pkt.get('layers', {})
        
        if not layers:
            continue
        
        row = []
        
        # Extract each field
        for col in columns[:-1]:
            value = extract_field_value(layers, col)
            converted = convert_value(value)
            row.append(converted)
            
            if converted != "?":
                field_stats[col] += 1
        
        # Add class placeholder
        row.append("?")
        
        writer.writerow(row)
        rows_written += 1
        
        if (idx + 1) % 100 == 0:
            print(f"  Processed {idx + 1} packets...")

print(f"\n✓ Conversion complete!")
print(f"  Output: {output_file}")
print(f"  Rows: {rows_written}")

# Statistics
print("\n" + "="*60)
print("Field Population Statistics")
print("="*60)

sorted_fields = sorted(field_stats.items(), key=lambda x: x[1], reverse=True)
print("\nTop 20 most populated fields:")
for col, count in sorted_fields[:20]:
    pct = (count / rows_written * 100) if rows_written > 0 else 0
    print(f"  {col:50s} {count:5d}/{rows_written:5d} ({pct:5.1f}%)")

zero_fields = [col for col, count in field_stats.items() if count == 0]
print(f"\nFields with NO data: {len(zero_fields)}/{len(field_stats)}")

total_possible = rows_written * len(field_stats)
total_populated = sum(field_stats.values())
overall_pct = (total_populated / total_possible * 100) if total_possible > 0 else 0

print(f"\nOverall field population: {total_populated:,}/{total_possible:,} ({overall_pct:.1f}%)")
print("\n" + "="*60)
print("Ready for ML detection!")
print("="*60)