#!/usr/bin/env python3
"""
AWID-2 Dataset Column Definitions and Parser
Based on AWID-2 documentation and 802.11 packet structure
"""

def get_awid2_columns():
    """
    Returns the actual 155 column names for AWID-2 dataset
    Based on 802.11 packet capture fields
    """
    columns = [
        # Frame-level information (1-10)
        'frame.interface_id',
        'frame.dlt',
        'frame.offset_shift',
        'frame.time_epoch',
        'frame.time_delta',
        'frame.time_delta_displayed',
        'frame.time_relative',
        'frame.number',
        'frame.len',
        'frame.cap_len',
        
        # Radiotap Header (11-25)
        'radiotap.version',
        'radiotap.pad',
        'radiotap.length',
        'radiotap.present.tsft',
        'radiotap.present.flags',
        'radiotap.present.rate',
        'radiotap.present.channel',
        'radiotap.present.fhss',
        'radiotap.present.dbm_antsignal',
        'radiotap.present.dbm_antnoise',
        'radiotap.present.lock_quality',
        'radiotap.present.tx_attenuation',
        'radiotap.present.db_tx_attenuation',
        'radiotap.present.dbm_tx_power',
        'radiotap.present.antenna',
        
        # Radiotap Data Fields (26-40)
        'radiotap.present.db_antsignal',
        'radiotap.present.db_antnoise',
        'radiotap.present.rxflags',
        'radiotap.present.xchannel',
        'radiotap.present.mcs',
        'radiotap.present.ampdu',
        'radiotap.present.vht',
        'radiotap.present.reserved',
        'radiotap.present.rtap_ns',
        'radiotap.present.vendor_ns',
        'radiotap.present.ext',
        'radiotap.mactime',
        'radiotap.flags.cfp',
        'radiotap.flags.preamble',
        'radiotap.flags.wep',
        
        # More Radiotap Flags (41-55)
        'radiotap.flags.frag',
        'radiotap.flags.fcs',
        'radiotap.flags.datapad',
        'radiotap.flags.badfcs',
        'radiotap.flags.shortgi',
        'radiotap.datarate',
        'radiotap.channel.freq',
        'radiotap.channel.type.turbo',
        'radiotap.channel.type.cck',
        'radiotap.channel.type.ofdm',
        'radiotap.channel.type.2ghz',
        'radiotap.channel.type.5ghz',
        'radiotap.channel.type.passive',
        'radiotap.channel.type.dynamic',
        'radiotap.channel.type.gfsk',
        
        # Signal Quality (56-65)
        'radiotap.channel.type.gsm',
        'radiotap.channel.type.sturbo',
        'radiotap.channel.type.half',
        'radiotap.channel.type.quarter',
        'radiotap.dbm_antsignal',
        'radiotap.antenna',
        'radiotap.rxflags.badplcp',
        'wlan.fc.type',
        'wlan.fc.subtype',
        'wlan.fc.version',
        
        # WLAN Frame Control (66-80)
        'wlan.fc.ds',
        'wlan.fc.frag',
        'wlan.fc.retry',
        'wlan.fc.pwrmgt',
        'wlan.fc.moredata',
        'wlan.fc.protected',
        'wlan.fc.order',
        'wlan.duration',
        'wlan.ra',
        'wlan.da',
        'wlan.ta',
        'wlan.sa',
        'wlan.bssid',
        'wlan.frag',
        'wlan.seq',
        
        # WLAN Management Frame Fields (81-95)
        'wlan.bar.type',
        'wlan.bar',
        'wlan.bar.compressed.tidinfo',
        'wlan.ba.control.ackpolicy',
        'wlan.ba.control.multitid',
        'wlan.ba.control.cbitmap',
        'wlan.bar.compressed.ssn',
        'wlan.ba.control.tid',
        'wlan.ba.bm',
        'wlan.fcs_good',
        'wlan_mgt.fixed.capabilities.ess',
        'wlan_mgt.fixed.capabilities.ibss',
        'wlan_mgt.fixed.capabilities.cfpoll.ap',
        'wlan_mgt.fixed.capabilities.privacy',
        'wlan_mgt.fixed.capabilities.preamble',
        
        # More Management Capabilities (96-110)
        'wlan_mgt.fixed.capabilities.pbcc',
        'wlan_mgt.fixed.capabilities.agility',
        'wlan_mgt.fixed.capabilities.spec_man',
        'wlan_mgt.fixed.capabilities.short_slot_time',
        'wlan_mgt.fixed.capabilities.apsd',
        'wlan_mgt.fixed.capabilities.radio_measurement',
        'wlan_mgt.fixed.capabilities.dsss_ofdm',
        'wlan_mgt.fixed.capabilities.del_blk_ack',
        'wlan_mgt.fixed.capabilities.imm_blk_ack',
        'wlan_mgt.fixed.listen_ival',
        'wlan_mgt.fixed.current_ap',
        'wlan_mgt.fixed.status_code',
        'wlan_mgt.fixed.timestamp',
        'wlan_mgt.fixed.beacon',
        'wlan_mgt.fixed.aid',
        
        # Tagged Parameters (111-125)
        'wlan_mgt.fixed.reason_code',
        'wlan_mgt.fixed.auth.alg',
        'wlan_mgt.fixed.auth_seq',
        'wlan_mgt.fixed.category_code',
        'wlan_mgt.fixed.htact',
        'wlan_mgt.fixed.chanwidth',
        'wlan_mgt.fixed.fragment',
        'wlan_mgt.fixed.sequence',
        'wlan_mgt.tagged.all',
        'wlan_mgt.ssid',
        'wlan_mgt.ds.current_channel',
        'wlan_mgt.tim.dtim_count',
        'wlan_mgt.tim.dtim_period',
        'wlan_mgt.tim.bmapctl.multicast',
        'wlan_mgt.tim.bmapctl.offset',
        
        # Country and Power (126-140)
        'wlan_mgt.country_info.environment',
        'wlan_mgt.rsn.version',
        'wlan_mgt.rsn.gcs.type',
        'wlan_mgt.rsn.pcs.count',
        'wlan_mgt.rsn.akms.count',
        'wlan_mgt.rsn.akms.type',
        'wlan_mgt.rsn.capabilities.preauth',
        'wlan_mgt.rsn.capabilities.no_pairwise',
        'wlan_mgt.rsn.capabilities.ptksa_replay_counter',
        'wlan_mgt.rsn.capabilities.gtksa_replay_counter',
        'wlan_mgt.rsn.capabilities.mfpr',
        'wlan_mgt.rsn.capabilities.mfpc',
        'wlan_mgt.rsn.capabilities.peerkey',
        'wlan_mgt.tcprep.trsmt_pow',
        'wlan_mgt.tcprep.link_mrg',
        
        # Extended Capabilities and HT (141-154)
        'wlan_mgt.extcap.b0',
        'wlan_mgt.extcap.b1',
        'wlan_mgt.extcap.b2',
        'wlan_mgt.extcap.b3',
        'wlan_mgt.extcap.b4',
        'wlan_mgt.extcap.b5',
        'wlan_mgt.extcap.b6',
        'wlan_mgt.extcap.b7',
        'wlan_mgt.extcap.b8',
        'wlan_mgt.extcap.b9',
        'wlan_mgt.extcap.b10',
        'wlan_mgt.extcap.b11',
        'wlan_mgt.extcap.b12',
        'wlan_mgt.extcap.b13',
        
        # Class label (155)
        'class'  # normal, flooding, injection, impersonation
    ]
    
    return columns

def get_feature_groups():
    """
    Returns feature groups for better understanding and feature selection
    """
    return {
        'frame_features': [
            'frame.time_epoch', 'frame.time_delta', 'frame.time_relative',
            'frame.len', 'frame.cap_len'
        ],
        'signal_features': [
            'radiotap.dbm_antsignal', 'radiotap.antenna', 'radiotap.datarate',
            'radiotap.channel.freq', 'radiotap.flags.badfcs'
        ],
        'mac_features': [
            'wlan.fc.type', 'wlan.fc.subtype', 'wlan.fc.ds', 
            'wlan.fc.retry', 'wlan.fc.pwrmgt', 'wlan.fc.protected',
            'wlan.duration', 'wlan.seq'
        ],
        'management_features': [
            'wlan_mgt.fixed.capabilities.privacy',
            'wlan_mgt.fixed.capabilities.ess',
            'wlan_mgt.fixed.beacon',
            'wlan_mgt.fixed.timestamp',
            'wlan_mgt.fixed.reason_code',
            'wlan_mgt.fixed.auth.alg'
        ],
        'security_features': [
            'wlan_mgt.rsn.version',
            'wlan_mgt.rsn.gcs.type',
            'wlan_mgt.rsn.akms.type',
            'wlan_mgt.rsn.capabilities.mfpr',
            'wlan_mgt.rsn.capabilities.mfpc'
        ]
    }

def get_important_features_for_rogue_ap():
    """
    Returns the most important features for rogue AP detection
    Based on domain knowledge and research papers
    """
    return [
        # Timing patterns (rogue APs often have different timing)
        'frame.time_delta',
        'frame.time_relative',
        'wlan_mgt.fixed.beacon',  # Beacon interval
        
        # Signal characteristics
        'radiotap.dbm_antsignal',  # Signal strength
        'radiotap.channel.freq',   # Channel frequency
        'radiotap.datarate',        # Data rate
        
        # Frame control fields
        'wlan.fc.type',
        'wlan.fc.subtype',
        'wlan.fc.retry',           # Retry patterns
        'wlan.fc.pwrmgt',          # Power management
        'wlan.fc.protected',       # Encryption status
        
        # Sequence numbers (can detect spoofing)
        'wlan.seq',
        'wlan.frag',
        
        # Management frame indicators
        'wlan_mgt.fixed.capabilities.privacy',
        'wlan_mgt.fixed.capabilities.ess',
        'wlan_mgt.ssid',
        
        # Security configuration
        'wlan_mgt.rsn.version',
        'wlan_mgt.rsn.akms.type',
        
        # Error indicators
        'radiotap.flags.badfcs',
        'wlan.fcs_good',
        
        # Frame sizes (attack patterns)
        'frame.len',
        'frame.cap_len'
    ]

def map_class_labels():
    """
    Returns the class label mapping for AWID-2
    """
    return {
        'normal': 0,           # Legitimate traffic
        'flooding': 1,         # Flooding attack (DoS)
        'injection': 1,        # Packet injection attack
        'impersonation': 1,    # Impersonation/Evil Twin attack
        
        # For binary classification (normal vs attack)
        'binary': {
            'normal': 0,
            'attack': 1
        }
    }

if __name__ == "__main__":
    columns = get_awid2_columns()
    print(f"AWID-2 has {len(columns)} columns")
    print(f"Last column is: {columns[-1]}")
    
    print("\nFeature Groups:")
    for group_name, features in get_feature_groups().items():
        print(f"  {group_name}: {len(features)} features")
    
    print("\nImportant features for Rogue AP detection:")
    important = get_important_features_for_rogue_ap()
    for i, feature in enumerate(important[:10], 1):
        print(f"  {i}. {feature}")