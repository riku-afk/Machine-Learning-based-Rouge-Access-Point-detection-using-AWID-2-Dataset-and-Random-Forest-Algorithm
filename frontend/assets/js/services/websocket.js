// WebSocket Service for real-time communication
window.WebSocketService = {
    socket: null,
    reconnectAttempts: 0,
    maxReconnectAttempts: 5,
    reconnectDelay: 1000,

    // Initialize WebSocket connection
    init() {
        console.log('🔌 WebSocket: Initializing...');
        this.connect();
        window.Helpers.debug('WebSocket service initialized');
    },

    // Connect to WebSocket
    connect() {
        try {
            this.socket = io(window.AppConfig.WEBSOCKET_URL);
            window.socket = this.socket;

            this.setupEventHandlers();
            console.log('✅ WebSocket connection established');
            window.Helpers.debug('WebSocket connection established');
        } catch (error) {
            console.error('❌ WebSocket connection failed:', error);
            window.Helpers.logError('WebSocket connection failed', error);
            this.handleReconnect();
        }
    },

    // Setup WebSocket event handlers
    setupEventHandlers() {
        if (!this.socket) return;

        // Connection events
        this.socket.on('connect', () => {
            console.log('WebSocket: Connected to server');
            window.Helpers.debug('WebSocket connected');
            this.updateConnectionStatus(true);
            this.reconnectAttempts = 0;
            console.log('WebSocket connected - NOT requesting stats (already loaded via REST API)');
        });

        this.socket.on('disconnect', (reason) => {
            console.warn('⚠️ WebSocket: Disconnected -', reason);
            window.Helpers.debug('WebSocket disconnected', reason);
            this.updateConnectionStatus(false);

            if (reason === 'io server disconnect') {
                window.Helpers.showNotification('Server disconnected', 'warning');
            } else {
                this.handleReconnect();
            }
        });

        this.socket.on('connect_error', (error) => {
            console.error('❌ WebSocket connection error:', error);
            window.Helpers.logError('WebSocket connection error', error);
            this.updateConnectionStatus(false);
            this.handleReconnect();
        });

        this.socket.on('connected', (data) => {
            console.log('WebSocket: Server connection confirmed', data);
            window.Helpers.debug('Server connection confirmed', data);
            window.Helpers.showNotification('Websocket Connected', 'success', 3000);
        });

        this.socket.on('threat_summary', (summary) => {
            console.log('📊 Threat Summary received:', summary);

            const threatCount = summary.total_threats;
            const totalPackets = summary.total_packets;
            const filename = summary.filename || 'Dataset';

            const message = `Dataset "${filename}" processed: ${threatCount} threats detected out of ${totalPackets} packets`;

            window.Helpers.showNotification(
                message,
                threatCount > 0 ? 'warning' : 'success',
                8000
            );

            if (window.NotificationIndicator) {
                window.NotificationIndicator.showThreatWarning();
            }

            // ✅ NEW: Update charts after threat detection
            if (window.Dashboard) {
                setTimeout(async () => {
                    console.log('🔄 Auto-updating stats and charts after threat detection...');
                    await window.Dashboard.loadStats();
                    await this.updateAllChartsAfterUpload();
                }, 1500);
            }
        });

        this.socket.on('dataset_processed', (data) => {
            console.log('📊 WebSocket: Dataset processing complete', data);
            window.Helpers.debug('Dataset processing complete', data);

            // ✅ NEW: Refresh dashboard data AND charts
            if (window.Dashboard) {
                setTimeout(async () => {
                    console.log('🔄 Auto-updating stats and charts after dataset processed...');

                    // Update stats
                    await window.Dashboard.loadStats();

                    // Update ALL charts
                    await this.updateAllChartsAfterUpload();

                }, 1500); // 1.5s delay to let database finish
            }
        });

        this.socket.on('stats_update', (stats) => {
            console.log('📊 WebSocket: Stats update received (ignoring - using REST API instead)', stats);
        });

        // Network scanning events
        this.socket.on('scan_started', (data) => {
            console.log('🔍 WebSocket: Scan started', data);
            if (window.NetworkScanner) {
                window.NetworkScanner.handleScanStarted(data);
            }
        });

        this.socket.on('scan_completed', (data) => {
            console.log('✅ WebSocket: Scan completed', data);
            if (window.NetworkScanner) {
                window.NetworkScanner.handleScanCompleted(data);
            }
        });

        this.socket.on('scan_error', (data) => {
            console.error('❌ WebSocket: Scan error', data);
            if (window.NetworkScanner) {
                window.NetworkScanner.handleScanError(data);
            }
        });

        this.socket.on('scan_progress', (data) => {
            console.log('📊 WebSocket: Scan progress', data);
            if (window.NetworkScanner) {
                window.NetworkScanner.handleScanProgress(data);
            }
        });
    },

    // ✅ NEW: Auto-update all charts after upload
    updateAllChartsAfterUpload: async function () {
        console.log('📊 [AUTO-UPDATE] Updating all charts after upload...');

        try {
            // 1. Update Attack Type Distribution Chart (both admin and user)
            if (window.Charts && window.Charts.loadAttackTypeData) {
                console.log('   📊 Updating Attack Type Distribution Chart...');
                await window.Charts.loadAttackTypeData();
            }

            // 2. Update User Activity Chart (admin only)
            if (window.roleManager && window.roleManager.isUserAdmin()) {
                if (window.Charts && window.Charts.loadUserActivityData) {
                    console.log('   👥 Updating User Activity Chart (Admin)...');
                    await window.Charts.loadUserActivityData();
                }
            }

            // 3. Update Detection Trends Chart
            if (window.Dashboard && window.Dashboard.loadChartData) {
                console.log('   📈 Updating Detection Trends Chart...');
                await window.Dashboard.loadChartData();
            }

            console.log('✅ [AUTO-UPDATE] All charts updated successfully');

            // Show success feedback
            window.Helpers.showNotification(
                '✅ Charts updated with latest data',
                'success',
                3000
            );

        } catch (error) {
            console.error('❌ [AUTO-UPDATE] Chart update error:', error);
        }
    },

    // Update connection status indicator
    updateConnectionStatus(connected) {
        const indicator = document.getElementById('status-indicator');
        if (indicator) {
            indicator.className = connected
                ? 'status-indicator status-online'
                : 'status-indicator status-offline';

            console.log(`🔌 Connection status updated: ${connected ? 'ONLINE' : 'OFFLINE'}`);
        }
    },

    // Handle new alert
    handleNewAlert(alert) {
        console.log('🚨 Handling new alert:', alert);

        if (window.AlertManager) {
            window.AlertManager.addAlert(alert);
        } else {
            this.addAlertToUI(alert);
        }

        const severity = alert.severity || 'medium';
        const notificationType = severity === 'high' ? 'error' : 'warning';
        window.Helpers.showNotification(
            `Security Alert: ${alert.message}`,
            notificationType,
            8000
        );

        if (window.Dashboard) {
            setTimeout(() => {
                console.log('🔄 Refreshing stats after alert...');
                window.Dashboard.loadStats();
            }, 1000);
        }
    },

    // Add alert to UI (fallback method)
    addAlertToUI(alert) {
        const container = document.getElementById('alerts-container');
        if (!container) return;

        if (container.textContent.includes('No active threats')) {
            container.innerHTML = '';
        }

        const alertElement = document.createElement('div');
        alertElement.className = `alert-item alert-severity-${alert.severity} fade-in`;
        alertElement.innerHTML = `
            <div class="alert-time">[${window.Helpers.formatDateTime(alert.timestamp)}]</div>
            <div class="alert-message">${alert.message}</div>
            <div class="alert-details">
                Network: ${alert.ssid || 'Unknown'} | 
                Signal: ${alert.rssi || 'N/A'} dBm | 
                Source: ${(alert.source || 'system').toUpperCase()}
            </div>
        `;

        container.insertBefore(alertElement, container.firstChild);

        const alerts = container.children;
        if (alerts.length > window.AppConfig.MAX_ALERTS_DISPLAY) {
            container.removeChild(alerts[alerts.length - 1]);
        }
    },

    // Handle reconnection
    handleReconnect() {
        if (this.reconnectAttempts >= this.maxReconnectAttempts) {
            console.error('❌ Max reconnection attempts reached');
            window.Helpers.showNotification('Connection lost. Please refresh the page.', 'error', 10000);
            return;
        }

        this.reconnectAttempts++;
        const delay = this.reconnectDelay * Math.pow(2, this.reconnectAttempts - 1);

        console.log(`🔄 Reconnection attempt ${this.reconnectAttempts}/${this.maxReconnectAttempts} in ${delay}ms`);

        setTimeout(() => {
            window.Helpers.debug(`Reconnection attempt ${this.reconnectAttempts}/${this.maxReconnectAttempts}`);
            this.connect();
        }, delay);
    },

    // Send message to server
    emit(event, data) {
        if (this.socket && this.socket.connected) {
            this.socket.emit(event, data);
            console.log(`📤 WebSocket emit: ${event}`, data);
            window.Helpers.debug(`WebSocket emit: ${event}`, data);
        } else {
            console.error('❌ Cannot emit: WebSocket not connected', { event, data });
            window.Helpers.logError('Cannot emit: WebSocket not connected', { event, data });
        }
    },

    // Manual stats request (if needed)
    requestStats() {
        console.warn('⚠️ Manual stats request via WebSocket - prefer REST API instead');
        this.emit('request_stats');
    },

    // Disconnect
    disconnect() {
        if (this.socket) {
            console.log('🔌 Disconnecting WebSocket...');
            this.socket.disconnect();
            this.socket = null;
            window.socket = null;
        }
    }
};