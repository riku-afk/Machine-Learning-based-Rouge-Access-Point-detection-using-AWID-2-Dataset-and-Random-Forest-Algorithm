# AWID-3 Dataset Complete Column Headers
# 253 Features + 1 Label = 254 Total Columns
# Generated for rogue access point detection using machine learning

# Complete AWID-3 column list (253 features + Label)
AWID3_COLUMNS = [
    # Frame Layer Information (8 columns)
    'frame.encap_type',
    'frame.len',
    'frame.number',
    'frame.time',
    'frame.time_delta',
    'frame.time_delta_displayed',
    'frame.time_epoch',
    'frame.time_relative',
    
    # RadioTap Header Fields (11 columns)
    'radiotap.channel.flags.cck',
    'radiotap.channel.flags.ofdm',
    'radiotap.channel.freq',
    'radiotap.datarate',
    'radiotap.dbm_antsignal',
    'radiotap.length',
    'radiotap.mactime',
    'radiotap.present.tsft',
    'radiotap.rxflags',
    'radiotap.timestamp.ts',
    'radiotap.vendor_oui',
    
    # WLAN (802.11) Core Fields (37 columns)
    'wlan.duration',
    'wlan.analysis.kck',
    'wlan.analysis.kek',
    'wlan.bssid',
    'wlan.country_info.fnm',
    'wlan.country_info.code',
    'wlan.da',
    'wlan.fc.ds',
    'wlan.fc.frag',
    'wlan.fc.order',
    'wlan.fc.moredata',
    'wlan.fc.protected',
    'wlan.fc.pwrmgt',
    'wlan.fc.type',
    'wlan.fc.retry',
    'wlan.fc.subtype',
    'wlan.fcs.bad_checksum',
    'wlan.fixed.beacon',
    'wlan.fixed.capabilities.ess',
    'wlan.fixed.capabilities.ibss',
    'wlan.fixed.reason_code',
    'wlan.fixed.timestamp',
    'wlan.ra',
    'wlan_radio.duration',
    'wlan.rsn.ie.gtk.key',
    'wlan.rsn.ie.igtk.key',
    'wlan.rsn.ie.pmkid',
    'wlan.sa',
    'wlan.seq',
    'wlan.ssid',
    'wlan.ta',
    'wlan.tag',
    'wlan.tag.length',
    'wlan_radio.channel',
    'wlan_radio.data_rate',
    'wlan_radio.end_tsf',
    'wlan_radio.frequency',
    'wlan_radio.signal_dbm',
    'wlan_radio.start_tsf',
    'wlan_radio.phy',
    'wlan_radio.timestamp',
    'wlan.rsn.capabilities.mfpc',
    
    # WLAN RSNA EAPOL Fields (6 columns)
    'wlan_rsna_eapol.keydes.msgnr',
    'wlan_rsna_eapol.keydes.data',
    'wlan_rsna_eapol.keydes.data_len',
    'wlan_rsna_eapol.keydes.key_info.key_mic',
    'wlan_rsna_eapol.keydes.nonce',
    
    # EAPOL Fields (4 columns)
    'eapol.keydes.key_len',
    'eapol.keydes.replay_counter',
    'eapol.len',
    'eapol.type',
    
    # LLC and ARP Fields (11 columns)
    'llc',
    'arp',
    'arp.hw.type',
    'arp.proto.type',
    'arp.hw.size',
    'arp.proto.size',
    'arp.opcode',
    'arp.src.hw_mac',
    'arp.src.proto_ipv4',
    'arp.dst.hw_mac',
    'arp.dst.proto_ipv4',
    
    # IP Layer Fields (8 columns)
    'ip.dst',
    'ip.proto',
    'ip.src',
    'ip.ttl',
    'ip.version',
    'data.data',
    'data.len',
    
    # ICMPv6 Fields (2 columns)
    'icmpv6.mldr.nb_mcast_records',
    'icmpv6.ni.nonce',
    
    # TCP Layer Fields (23 columns)
    'tcp.ack',
    'tcp.ack_raw',
    'tcp.analysis',
    'tcp.analysis.flags',
    'tcp.analysis.retransmission',
    'tcp.analysis.reused_ports',
    'tcp.analysis.rto_frame',
    'tcp.checksum',
    'tcp.checksum.status',
    'tcp.flags.syn',
    'tcp.dstport',
    'tcp.flags.ack',
    'tcp.flags.fin',
    'tcp.flags.push',
    'tcp.flags.reset',
    'tcp.option_len',
    'tcp.payload',
    'tcp.seq',
    'tcp.seq_raw',
    'tcp.srcport',
    'tcp.time_delta',
    'tcp.time_relative',
    
    # UDP Layer Fields (8 columns)
    'udp.dstport',
    'udp.srcport',
    'udp.length',
    'udp.payload',
    'udp.time_relative',
    'udp.time_delta',
    
    # NetBIOS Fields (4 columns)
    'nbns',
    'nbss.continuation_data',
    'nbss.type',
    'nbss.length',
    
    # LDAP Fields (1 column)
    'ldap',
    
    # SMB v1 Fields (11 columns)
    'smb.access.generic_execute',
    'smb.access.generic_read',
    'smb.access.generic_write',
    'smb.flags.notify',
    'smb.flags.response',
    'smb.flags2.nt_error',
    'smb.flags2.sec_sig',
    'smb.mid',
    'smb.nt_status',
    'smb.server_component',
    'smb.pid.high',
    'smb.tid',
    
    # SMB v2 Fields (17 columns)
    'smb2.acct',
    'smb2.auth_frame',
    'smb2.buffer_code',
    'smb2.cmd',
    'smb2.data_offset',
    'smb2.domain',
    'smb2.fid',
    'smb2.filename',
    'smb2.header_len',
    'smb2.host',
    'smb2.msg_id',
    'smb2.pid',
    'smb2.previous_sesid',
    'smb2.protocol_id',
    'smb2.sesid',
    'smb2.session_flags',
    'smb2.tid',
    'smb2.write_length',
    
    # DHCP Fields (12 columns)
    'dhcp',
    'dhcp.client_id.duid_ll_hw_type',
    'dhcp.cookie',
    'dhcp.hw.addr_padding',
    'dhcp.hw.mac_addr',
    'dhcp.id',
    'dhcp.ip.client',
    'dhcp.ip.relay',
    'dhcp.ip.server',
    'dhcp.option.broadcast_address',
    'dhcp.option.dhcp_server_id',
    'dhcp.option.router',
    'dhcp.option.vendor.bsdp.message_type',
    
    # DNS and mDNS Fields (25 columns)
    'mdns',
    'dns',
    'dns.a',
    'dns.count.add_rr',
    'dns.count.answers',
    'dns.count.auth_rr',
    'dns.count.labels',
    'dns.count.queries',
    'dns.flags.authoritative',
    'dns.flags.checkdisable',
    'dns.flags.opcode',
    'dns.flags.response',
    'dns.id',
    'dns.ptr.domain_name',
    'dns.qry.name',
    'dns.qry.name.len',
    'dns.resp.len',
    'dns.resp.name',
    'dns.resp.ttl',
    'dns.resp.len.1',
    'dns.retransmit_request',
    'dns.retransmit_response',
    'dns.time',
    
    # SSDP and HTTP Fields (30 columns)
    'ssdp',
    'http.connection',
    'http.content_length',
    'http.content_type',
    'http.date',
    'http.file_data',
    'http.host',
    'http.last_modified',
    'http.location',
    'http.next_request_in',
    'http.next_response_in',
    'http.request.full_uri',
    'http.request.line',
    'http.request.method',
    'http.request.uri.path',
    'http.request.uri.query',
    'http.request.uri.query.parameter',
    'http.request.version',
    'http.request_in',
    'http.response.code',
    'http.response.code.desc',
    'http.response.line',
    'http.response.phrase',
    'http.response.version',
    'http.response_for.uri',
    'http.response_in',
    'http.referer',
    'http.time',
    'http.server',
    
    # JSON Fields (2 columns)
    'json.value.string',
    'json.key',
    
    # SSH Fields (17 columns)
    'ssh.cookie',
    'ssh.compression_algorithms_client_to_server_length',
    'ssh.compression_algorithms_server_to_client_length',
    'ssh.direction',
    'ssh.dh_gex.max',
    'ssh.dh_gex.min',
    'ssh.dh_gex.nbits',
    'ssh.encryption_algorithms_client_to_server_length',
    'ssh.encryption_algorithms_server_to_client_length',
    'ssh.host_key.length',
    'ssh.host_key.type_length',
    'ssh.kex_algorithms_length',
    'ssh.mac_algorithms_client_to_server_length',
    'ssh.mac_algorithms_server_to_client_length',
    'ssh.message_code',
    'ssh.mpint_length',
    'ssh.packet_length',
    'ssh.packet_length_encrypted',
    'ssh.padding_length',
    'ssh.padding_string',
    'ssh.protocol',
    'ssh.server_host_key_algorithms_length',
    
    # TLS/SSL Fields (11 columns)
    'tls.alert_message.desc',
    'tls.alert_message.level',
    'tls.app_data_proto',
    'tls.compress_certificate.compressed_certificate_message.length',
    'tls.connection_id',
    'tls.handshake.extension.type',
    'tls.handshake.extensions_key_share_group',
    'tls.handshake.session_ticket_length',
    'tls.handshake.version',
    'tls.record.content_type',
    'tls.record.version',
    
    # Target Label
    'Label'
]

# Column categorization for preprocessing
DATETIME_COLUMNS = [
    'frame.time',
    'frame.time_delta',
    'frame.time_delta_displayed', 
    'frame.time_epoch',
    'frame.time_relative',
    'radiotap.mactime',
    'radiotap.timestamp.ts',
    'wlan.fixed.timestamp',
    'wlan_radio.duration',
    'wlan_radio.end_tsf',
    'wlan_radio.start_tsf',
    'wlan_radio.timestamp',
    'tcp.time_delta',
    'tcp.time_relative',
    'udp.time_relative',
    'udp.time_delta',
    'dns.time',
    'http.date',
    'http.last_modified',
    'http.time'
]

# Categorical columns (MAC addresses, protocol names, etc.)
CATEGORICAL_COLUMNS = [
    'wlan.bssid',
    'wlan.da',
    'wlan.sa',
    'wlan.ta',
    'wlan.ra',
    'wlan.ssid',
    'arp.src.hw_mac',
    'arp.dst.hw_mac',
    'arp.src.proto_ipv4',
    'arp.dst.proto_ipv4',
    'ip.dst',
    'ip.src',
    'dhcp.hw.mac_addr',
    'dhcp.ip.client',
    'dhcp.ip.relay',
    'dhcp.ip.server',
    'dhcp.option.broadcast_address',
    'dhcp.option.dhcp_server_id',
    'dhcp.option.router',
    'dns.ptr.domain_name',
    'dns.qry.name',
    'dns.resp.name',
    'http.host',
    'http.location',
    'http.request.full_uri',
    'http.request.uri.path',
    'http.request.uri.query',
    'http.server',
    'http.referer',
    'smb2.domain',
    'smb2.filename',
    'smb2.host',
    'wlan.country_info.code'
]

# High-risk data leakage columns (should be dropped)
DATA_LEAKAGE_COLUMNS = [
    'frame.number',
    'frame.time',
    'frame.time_delta', 
    'frame.time_delta_displayed',
    'frame.time_epoch',
    'frame.time_relative',
    'radiotap.mactime',
    'radiotap.timestamp.ts',
    'wlan.fixed.timestamp',
    'wlan_radio.end_tsf',
    'wlan_radio.start_tsf', 
    'wlan_radio.timestamp',
    'tcp.time_delta',
    'tcp.time_relative',
    'udp.time_relative',
    'udp.time_delta',
    'dns.time',
    'http.time'
]

def get_awid3_features():
    """Return feature columns (all except Label)"""
    return AWID3_COLUMNS[:-1]

def get_awid3_target():
    """Return target column name"""
    return AWID3_COLUMNS[-1]

def get_safe_features():
    """Return features that are safe from data leakage"""
    return [col for col in get_awid3_features() if col not in DATA_LEAKAGE_COLUMNS]

def validate_columns(df_columns):
    """Validate that dataframe has expected AWID-3 columns"""
    expected = set(AWID3_COLUMNS)
    actual = set(df_columns)
    
    if expected == actual:
        return True, "All columns match AWID-3 specification"
    
    missing = expected - actual
    extra = actual - expected
    
    return False, f"Missing: {missing}, Extra: {extra}"

# For academic reporting
COLUMN_STATISTICS = {
    'total_columns': len(AWID3_COLUMNS),
    'feature_columns': len(AWID3_COLUMNS) - 1,
    'datetime_columns': len(DATETIME_COLUMNS),
    'categorical_columns': len(CATEGORICAL_COLUMNS),
    'data_leakage_risk': len(DATA_LEAKAGE_COLUMNS),
    'safe_features': len(get_safe_features())
}

if __name__ == "__main__":
    print("AWID-3 Dataset Column Information")
    print("=" * 50)
    print(f"Total columns: {COLUMN_STATISTICS['total_columns']}")
    print(f"Features: {COLUMN_STATISTICS['feature_columns']}")
    print(f"Target: 1 (Label)")
    print(f"Datetime columns: {COLUMN_STATISTICS['datetime_columns']}")
    print(f"Categorical columns: {COLUMN_STATISTICS['categorical_columns']}")
    print(f"Data leakage risk: {COLUMN_STATISTICS['data_leakage_risk']}")
    print(f"Safe features: {COLUMN_STATISTICS['safe_features']}")
    print("\nFirst 10 features:")
    for i, col in enumerate(get_awid3_features()[:10], 1):
        print(f"  {i:2d}. {col}")