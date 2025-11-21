// Network Scanning Component
window.NetworkScanner = {
    // Component state
    isScanning: false,
    scanTimeout: null,

    // Initialize the network scanning component
    init() {
        this.setupEventListeners();
        this.checkScannerStatus();
        window.Helpers.debug('Network Scanner component initialized');
    },

    // Setup event listeners for network scanning
    setupEventListeners() {
        const scanButton = document.getElementById('scan-button');
        if (scanButton) {
            scanButton.addEventListener('click', (e) => {
                e.preventDefault();
                this.startScan();
            });
        }

        // WebSocket events for scanning
        if (window.socket) {
            window.socket.on('scan_started', (data) => {
                this.handleScanStarted(data);
            });

            window.socket.on('scan_completed', (data) => {
                this.handleScanCompleted(data);
            });

            window.socket.on('scan_error', (data) => {
                this.handleScanError(data);
            });

            window.socket.on('scan_progress', (data) => {
                this.handleScanProgress(data);
            });
        }
    },

    // Check if network scanner is available
    // async checkScannerStatus() {
    //     try {
    //         const response = await fetch(`${window.AppConfig.API_BASE}/scan-status`);
    //         const status = await response.json();

    //         if (response.ok && status.available) {
    //             this.updateScannerUI(true, status);
    //         } else {
    //             this.updateScannerUI(false, status);
    //         }
    //     } catch (error) {
    //         window.Helpers.logError('Scanner status check failed', error);
    //         this.updateScannerUI(false, { error: error.message });
    //     }
    // },

    // Update scanner UI based on availability
    // updateScannerUI(available, status) {
    //     const scanButton = document.getElementById('scan-button');
    //     const statusDiv = document.getElementById('scan-status');

    //     if (!available) {
    //         scanButton.disabled = true;
    //         scanButton.innerHTML = '📡 Scanner Unavailable';
    //         scanButton.classList.add('btn-secondary');

    //         if (statusDiv) {
    //             statusDiv.className = 'scan-status error';
    //             statusDiv.innerHTML = `
    //                 [SCANNER OFFLINE] ${status.error || 'Network scanner not available'}
    //                 <br><small>Check WiFi adapter and run as administrator if needed</small>
    //             `;
    //             window.Helpers.showElement(statusDiv);
    //         }
    //     } else {
    //         scanButton.disabled = false;
    //         scanButton.innerHTML = '📡 Start Network Scan';
    //         scanButton.classList.remove('btn-secondary');

    //         if (statusDiv && status.system) {
    //             statusDiv.className = 'scan-status success';
    //             statusDiv.innerHTML = `
    //                 [SCANNER READY] Platform: ${status.system.toUpperCase()} | 
    //                 Capabilities: WiFi Detection, Signal Analysis, ML Classification
    //             `;
    //             window.Helpers.showElement(statusDiv);
    //         }
    //     }
    // },

    // Start network scan
    // async startScan() {
    //     if (this.isScanning) {
    //         window.Helpers.showNotification('Scan already in progress', 'warning');
    //         return;
    //     }

    //     const scanButton = document.getElementById('scan-button');
    //     const statusDiv = document.getElementById('scan-status');
    //     const resultsDiv = document.getElementById('scan-results');

    //     // Clear previous results
    //     if (resultsDiv) {
    //         resultsDiv.innerHTML = '';
    //     }

    //     // Show loading state
    //     window.Helpers.showButtonLoading(scanButton, 'Scanning Networks...');
    //     this.isScanning = true;

    //     if (statusDiv) {
    //         statusDiv.className = 'scan-status scanning';
    //         statusDiv.innerHTML = `
    //             <span class="loading-dots">[SCANNING]</span> Detecting WiFi networks in your environment
    //             <div style="margin-top: 10px; font-size: 0.9rem; color: #7f8c8d;">
    //                 This may take 30-60 seconds depending on your environment
    //             </div>
    //         `;
    //         window.Helpers.showElement(statusDiv);
    //     }

    //     // Set timeout for scan
    //     this.scanTimeout = setTimeout(() => {
    //         this.handleScanTimeout();
    //     }, window.AppConfig.SCAN_TIMEOUT);

    //     try {
    //         const response = await fetch(`${window.AppConfig.API_BASE}/scan-networks`, {
    //             method: 'POST',
    //             headers: {
    //                 'Content-Type': 'application/json'
    //             },
    //             body: JSON.stringify({
    //                 classify: true,
    //                 save_to_database: true
    //             })
    //         });

    //         const result = await response.json();

    //         if (response.ok && result.success) {
    //             this.displayScanResults(result);
    //             window.Helpers.showNotification(`Scan complete: ${result.summary.total_processed} networks analyzed`, 'success');
    //         } else {
    //             throw new Error(result.error || 'Scan failed');
    //         }

    //     } catch (error) {
    //         window.Helpers.logError('Network scan failed', error);
    //         this.handleScanError({ error: error.message });
    //     } finally {
    //         // Clean up
    //         clearTimeout(this.scanTimeout);
    //         this.isScanning = false;
    //         window.Helpers.hideButtonLoading(scanButton);
    //     }
    // },

    // Handle scan started event
    // handleScanStarted(data) {
    //     window.Helpers.debug('Scan started', data);
    //     const statusDiv = document.getElementById('scan-status');

    //     if (statusDiv) {
    //         statusDiv.className = 'scan-status scanning';
    //         statusDiv.innerHTML = `
    //             <span class="loading-dots">[ACTIVE SCAN]</span> ${data.message || 'Network scanning in progress'}
    //         `;
    //     }
    // },

    // // Handle scan progress updates
    // handleScanProgress(data) {
    //     window.Helpers.debug('Scan progress', data);
    //     const statusDiv = document.getElementById('scan-status');

    //     if (statusDiv) {
    //         statusDiv.innerHTML = `
    //             <span class="loading-dots">[${data.stage?.toUpperCase() || 'SCANNING'}]</span> 
    //             ${data.message || 'Processing networks'}
    //             ${data.networks_found ? `<br><small>Networks found: ${data.networks_found}</small>` : ''}
    //         `;
    //     }
    // },

    // // Handle scan completion
    // handleScanCompleted(data) {
    //     window.Helpers.debug('Scan completed', data);
    //     const statusDiv = document.getElementById('scan-status');

    //     if (statusDiv) {
    //         statusDiv.className = 'scan-status success';
    //         statusDiv.innerHTML = `
    //             [SCAN COMPLETE] ${data.message || 'Network analysis finished'}
    //             <br><small>Total: ${data.summary?.total_processed || 0} networks | 
    //             Threats: ${data.summary?.rogue_detected || 0}</small>
    //         `;
    //     }

    //     // Refresh dashboard data
    //     if (window.Dashboard) {
    //         window.Dashboard.loadStats();
    //         window.Dashboard.loadChartData();
    //     }
    // },

    // // Handle scan error
    // handleScanError(data) {
    //     window.Helpers.logError('Scan error received', data);
    //     const statusDiv = document.getElementById('scan-status');
    //     const resultsDiv = document.getElementById('scan-results');

    //     if (statusDiv) {
    //         statusDiv.className = 'scan-status error';
    //         statusDiv.innerHTML = `
    //             [SCAN FAILED] ${data.error || 'Unknown error occurred'}
    //             <br><small>Check your WiFi adapter and permissions</small>
    //         `;
    //     }

    //     if (resultsDiv) {
    //         resultsDiv.innerHTML = `
    //             <div class="network-item rogue">
    //                 <div class="network-header">
    //                     <span class="network-ssid">Scan Error</span>
    //                     <span class="network-status threat">FAILED</span>
    //                 </div>
    //                 <div style="color: #bdc3c7; margin-top: 10px;">
    //                     ${data.error || 'Network scanning failed. Please try again.'}
    //                 </div>
    //             </div>
    //         `;
    //     }

    //     window.Helpers.showNotification('Network scan failed: ' + (data.error || 'Unknown error'), 'error');
    // },

    // // Handle scan timeout
    // handleScanTimeout() {
    //     window.Helpers.logError('Scan timeout', 'Network scan exceeded maximum time limit');
    //     this.handleScanError({
    //         error: 'Scan timeout - operation took too long. Please try again.'
    //     });
    //     this.isScanning = false;

    //     const scanButton = document.getElementById('scan-button');
    //     if (scanButton) {
    //         window.Helpers.hideButtonLoading(scanButton);
    //     }
    // },

    // Display scan results
    // displayScanResults(data) {
    //     const resultsDiv = document.getElementById('scan-results');
    //     if (!resultsDiv) return;

    //     const { networks, summary } = data;

    //     // Create summary section
    //     const summaryHtml = `
    //         <div class="scan-summary">
    //             <h4>[SCAN RESULTS] Network Analysis Complete</h4>
    //             <div class="summary-grid">
    //                 <div class="summary-item">
    //                     <div class="summary-value">${summary.total_processed || 0}</div>
    //                     <div class="summary-label">Networks Found</div>
    //                 </div>
    //                 <div class="summary-item">
    //                     <div class="summary-value">${summary.rogue_detected || 0}</div>
    //                     <div class="summary-label">Threats Detected</div>
    //                 </div>
    //                 <div class="summary-item">
    //                     <div class="summary-value">${summary.legitimate_detected || 0}</div>
    //                     <div class="summary-label">Safe Networks</div>
    //                 </div>
    //                 <div class="summary-item">
    //                     <div class="summary-value">${summary.rogue_rate || '0%'}</div>
    //                     <div class="summary-label">Threat Rate</div>
    //                 </div>
    //             </div>
    //         </div>
    //     `;

    //     // Create network list
    //     const networksHtml = networks
    //         .slice(0, window.AppConfig.MAX_SCAN_RESULTS_DISPLAY)
    //         .map(network => this.createNetworkCard(network))
    //         .join('');

    //     const moreNetworksHtml = networks.length > window.AppConfig.MAX_SCAN_RESULTS_DISPLAY
    //         ? `<div style="padding: 15px; text-align: center; color: #7f8c8d; font-family: 'Consolas', monospace;">
    //             ... and ${networks.length - window.AppConfig.MAX_SCAN_RESULTS_DISPLAY} more networks
    //            </div>`
    //         : '';

    //     resultsDiv.innerHTML = `
    //         ${summaryHtml}
    //         <div style="max-height: 400px; overflow-y: auto; border: 1px solid rgba(0, 255, 136, 0.3); border-radius: 8px;">
    //             ${networksHtml}
    //             ${moreNetworksHtml}
    //         </div>
    //     `;

    //     window.Helpers.showElement(resultsDiv);
    // },

    // Create individual network card
    // createNetworkCard(network) {
    //     const isRogue = network.final_prediction === 'rogue' || network.ml_prediction === 1;
    //     const cardClass = isRogue ? 'rogue' : 'legitimate';
    //     const confidence = network.final_confidence || network.ml_confidence || 0;
    //     const confidencePercent = Math.round(confidence * 100);

    //     return `
    //         <div class="network-item ${cardClass}">
    //             <div class="network-header">
    //                 <span class="network-ssid">${network.ssid}</span>
    //                 ${window.Helpers.createStatusBadge(isRogue ? 'rogue' : 'legitimate', confidence)}
    //             </div>

    //             ${window.Helpers.createNetworkDetails(network)}

    //             <div class="network-confidence">
    //                 <strong>ML Analysis:</strong> 
    //                 ${network.ml_explanation || 'Analysis complete'} | 
    //                 Risk Level: ${(network.ml_risk_level || 'medium').toUpperCase()}
    //                 ${network.classification_reasons && network.classification_reasons.length > 0
    //             ? `<br><small>Flags: ${network.classification_reasons.join(', ')}</small>`
    //             : ''
    //         }
    //             </div>
    //         </div>
    //     `;
    // },

    // // Manual trigger for WebSocket-based scanning
    // triggerWebSocketScan() {
    //     if (window.socket && window.socket.connected) {
    //         window.socket.emit('start_scan', {
    //             timestamp: new Date().toISOString(),
    //             source: 'dashboard_websocket'
    //         });
    //     } else {
    //         window.Helpers.showNotification('WebSocket connection not available', 'warning');
    //     }
    // }
};