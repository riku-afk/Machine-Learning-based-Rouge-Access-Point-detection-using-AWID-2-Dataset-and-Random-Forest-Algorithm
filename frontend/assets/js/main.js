window.Dashboard = {
    // Component state
    isLoading: false,
    lastUpdateTime: null,
    refreshInterval: null,
    initialized: false,

    // Initialize dashboard
    async init() {
        if (this.initialized) {
            console.log('📊 Dashboard already initialized');
            return;
        }

        console.log('📊 Initializing Enhanced Dashboard...');

        try {
            // Initialize UI handlers
            this.setupUIHandlers();
            this.setupKeyboardShortcuts();

            // Initialize charts
            await this.initializeCharts();

            // Load all data
            await this.loadAllData();

            // Show admin-only sections
            this.showAdminSections();

            // Start auto-refresh
            this.startAutoRefresh();

            this.initialized = true;
            console.log('✅ Enhanced Dashboard initialized');

        } catch (error) {
            console.error('❌ Dashboard initialization error:', error);
        }
    },

    // ============================================================
    // CHART INITIALIZATION
    // ============================================================
    async initializeCharts() {
        console.log('📊 Initializing all charts...');

        // Wait for Charts component to be available
        if (!window.Charts) {
            console.warn('⚠️ Charts component not loaded, waiting...');
            await new Promise(resolve => setTimeout(resolve, 1000));
        }

        // Initialize charts
        if (window.Charts) {
            window.Charts.init();
        } else {
            console.error('❌ Charts component still not available');
        }
    },

    // ============================================================
    // DATA LOADING
    // ============================================================
    async loadAllData() {
        console.log('📊 Loading all dashboard data...');

        try {
            // Load all data in parallel for faster loading
            await Promise.all([
                this.loadStats(),
                this.loadPerformanceMetrics(),
                this.loadChartData(),
                this.loadAttackTypeData(),
                this.loadUserActivityData() // Will check admin status internally
            ]);

            this.updateLastRefreshTime();

        } catch (error) {
            console.error('❌ Error loading dashboard data:', error);
        }
    },

    async loadStats() {
        try {
            const response = await window.API.authManager.authenticatedFetch('/api/stats');
            const stats = await response.json();

            // Update stat cards
            document.getElementById('total-scanned').textContent =
                stats.total_scanned?.toLocaleString() || '0';
            document.getElementById('rogue-detected').textContent =
                stats.rogue_detected?.toLocaleString() || '0';
            document.getElementById('legitimate-aps').textContent =
                stats.legitimate_aps?.toLocaleString() || '0';
            document.getElementById('rogue-rate').textContent =
                (stats.rogue_rate || 0) + '%';

            console.log('✅ Stats loaded:', stats);
        } catch (error) {
            console.error('❌ Error loading stats:', error);
        }
    },

    async loadPerformanceMetrics() {
        try {
            const response = await window.API.authManager.authenticatedFetch('/api/performance');
            const data = await response.json();

            if (data.latest_training && data.latest_training.models) {
                const rf = data.latest_training.models.random_forest;

                document.getElementById('rf-accuracy').textContent =
                    (rf.accuracy * 100).toFixed(2) + '%';
                document.getElementById('rf-precision').textContent =
                    (rf.precision * 100).toFixed(2) + '%';
                document.getElementById('rf-f1_score').textContent =
                    (rf.f1_score * 100).toFixed(2) + '%';
                document.getElementById('rf-recall').textContent =
                    (rf.recall * 100).toFixed(2) + '%';
            }

            console.log('✅ Performance metrics loaded');
        } catch (error) {
            console.error('❌ Error loading performance metrics:', error);
        }
    },

    async loadChartData() {
        try {
            const response = await window.API.getChartData();
            if (response && !response.error && window.Charts) {
                window.Charts.updateTrendChart(response);
            }
        } catch (error) {
            console.error('❌ Error loading chart data:', error);
        }
    },

    async loadAttackTypeData() {
        try {
            console.log('📊 Loading attack type distribution...');

            const response = await window.API.authManager.authenticatedFetch('/api/attack-type-stats');
            const data = await response.json();

            if (data && !data.error) {
                // Update chart
                if (window.Charts && window.Charts.updateAttackTypeChart) {
                    window.Charts.updateAttackTypeChart(data);
                }

                // Update percentage displays
                this.updateAttackTypePercentages(data);

                console.log('✅ Attack type data loaded:', data);
            }
        } catch (error) {
            console.error('❌ Error loading attack type data:', error);
        }
    },

    async loadUserActivityData() {
        // Only load if admin
        if (!window.roleManager || !window.roleManager.isUserAdmin()) {
            console.log('ℹ️ User activity chart skipped (not admin)');
            return;
        }

        try {
            console.log('📊 Loading user activity data...');

            const response = await window.API.authManager.authenticatedFetch('/api/user-activity-stats');
            const data = await response.json();

            if (data && !data.error) {
                // Update chart
                if (window.Charts && window.Charts.updateUserActivityChart) {
                    window.Charts.updateUserActivityChart(data.users);
                }

                // Update summary displays
                this.updateUserActivitySummary(data);

                console.log('✅ User activity data loaded:', data.summary);
            }
        } catch (error) {
            console.error('❌ Error loading user activity data:', error);
        }
    },

    // ============================================================
    // UI UPDATES FOR NEW CHARTS
    // ============================================================
    updateAttackTypePercentages(data) {
        if (!data || !data.percentages) return;

        const elements = {
            'normal-percent': data.percentages.normal,
            'flooding-percent': data.percentages.flooding,
            'injection-percent': data.percentages.injection,
            'impersonation-percent': data.percentages.impersonation
        };

        Object.entries(elements).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value.toFixed(1) + '%';
            }
        });
    },

    updateUserActivitySummary(data) {
        if (!data || !data.summary) return;

        const elements = {
            'total-active-users': data.summary.active_users.toLocaleString(),
            'total-user-uploads': data.summary.total_uploads.toLocaleString(),
            'avg-uploads-per-user': data.summary.avg_uploads_per_user.toFixed(1)
        };

        Object.entries(elements).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value;
            }
        });
    },

    showAdminSections() {
        // Show admin-only charts and sections
        if (window.roleManager && window.roleManager.isUserAdmin()) {
            const adminElements = document.querySelectorAll('.admin-only');
            adminElements.forEach(element => {
                element.style.display = 'block';
            });
            console.log('✅ Admin sections visible');
        }
    },

    // ============================================================
    // AUTO-REFRESH
    // ============================================================
    startAutoRefresh() {
        // Refresh data every 30 seconds
        this.refreshInterval = setInterval(() => {
            console.log('🔄 Auto-refreshing dashboard data...');
            this.loadAllData();
        }, 30000);

        console.log('✅ Auto-refresh started (30s interval)');
    },

    stopAutoRefresh() {
        if (this.refreshInterval) {
            clearInterval(this.refreshInterval);
            this.refreshInterval = null;
            console.log('🛑 Auto-refresh stopped');
        }
    },

    // ============================================================
    // EXISTING UI HANDLERS (FROM YOUR ORIGINAL CODE)
    // ============================================================
    setupUIHandlers() {
        this.setupStatusIndicators();
        this.setupStatsCardInteractions();
        this.setupGlobalHandlers();
    },

    setupStatusIndicators() {
        const statusIndicators = document.querySelectorAll('.status-indicator');
        statusIndicators.forEach(indicator => {
            indicator.addEventListener('click', () => {
                this.showSystemInfo();
            });
        });
    },

    setupStatsCardInteractions() {
        const statCards = document.querySelectorAll('.stat-card');

        statCards.forEach(card => {
            card.addEventListener('click', () => {
                this.handleStatCardClick(card);
            });

            card.addEventListener('mouseenter', () => {
                this.showStatCardTooltip(card);
            });

            card.addEventListener('mouseleave', () => {
                this.hideStatCardTooltip(card);
            });
        });
    },

    handleStatCardClick(card) {
        const statType = this.getStatType(card);

        switch (statType) {
            case 'total':
                this.showDetectionHistory();
                break;
            case 'rogue':
                this.showRogueNetworkDetails();
                break;
            case 'safe':
                this.showLegitimateNetworkDetails();
                break;
            case 'rate':
                this.showThreatAnalysis();
                break;
        }
    },

    getStatType(card) {
        const value = card.querySelector('.stat-value');
        if (!value) return null;

        if (value.classList.contains('stat-total')) return 'total';
        if (value.classList.contains('stat-rogue')) return 'rogue';
        if (value.classList.contains('stat-safe')) return 'safe';
        if (value.classList.contains('stat-rate')) return 'rate';

        return null;
    },

    showSystemInfo() {
        const systemInfo = {
            timestamp: new Date().toISOString(),
            browser: navigator.userAgent,
            connection: window.socket ? window.socket.connected : false,
            lastUpdate: this.lastUpdateTime
        };

        window.Helpers.showNotification(
            `System Status:\nConnection: ${systemInfo.connection ? 'Online' : 'Offline'}\nLast Update: ${systemInfo.lastUpdate || 'Never'}`,
            'info',
            5000
        );
    },

    async showDetectionHistory() {
        try {
            const data = await window.API.getDetections(100);
            this.displayDetectionModal(data.detections);
        } catch (error) {
            window.Helpers.showNotification('Failed to load detection history', 'error');
        }
    },

    async showRogueNetworkDetails() {
        try {
            const data = await window.API.getDetections(50);
            const rogueNetworks = data.detections.filter(d => d.prediction === 1);
            this.displayNetworkDetailsModal(rogueNetworks, 'Rogue Networks');
        } catch (error) {
            window.Helpers.showNotification('Failed to load rogue network details', 'error');
        }
    },

    async showLegitimateNetworkDetails() {
        try {
            const data = await window.API.getDetections(50);
            const legitNetworks = data.detections.filter(d => d.prediction === 0);
            this.displayNetworkDetailsModal(legitNetworks, 'Legitimate Networks');
        } catch (error) {
            window.Helpers.showNotification('Failed to load legitimate network details', 'error');
        }
    },

    showThreatAnalysis() {
        const stats = this.getCurrentStats();
        const analysis = this.generateThreatAnalysis(stats);
        this.displayAnalysisModal(analysis);
    },

    // ============================================================
    // MODAL DISPLAYS (FROM YOUR ORIGINAL CODE)
    // ============================================================
    displayDetectionModal(detections) {
        const modalContent = `
            <div class="modal-overlay" onclick="this.remove()">
                <div class="modal-content" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3>Detection History</h3>
                        <button class="modal-close" onclick="this.parentElement.parentElement.parentElement.remove()">✕</button>
                    </div>
                    <div class="modal-body">
                        <div style="max-height: 400px; overflow-y: auto;">
                            ${detections.slice(0, 20).map(d => `
                                <div class="detection-item">
                                    <strong>${d.ssid || 'Unknown'}</strong> - 
                                    <span class="${d.prediction === 1 ? 'threat' : 'safe'}">
                                        ${d.prediction === 1 ? 'THREAT' : 'SAFE'}
                                    </span>
                                    <br>
                                    <small>
                                        ${window.Helpers.formatDateTime(d.timestamp)} | 
                                        Confidence: ${Math.round(d.confidence * 100)}%
                                    </small>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                </div>
            </div>
        `;

        this.insertModal(modalContent);
    },

    displayNetworkDetailsModal(networks, title) {
        const modalContent = `
            <div class="modal-overlay" onclick="this.remove()">
                <div class="modal-content" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3>${title} (${networks.length})</h3>
                        <button class="modal-close" onclick="this.parentElement.parentElement.parentElement.remove()">✕</button>
                    </div>
                    <div class="modal-body">
                        <div style="max-height: 400px; overflow-y: auto;">
                            ${networks.slice(0, 15).map(n => `
                                <div class="network-detail-item">
                                    <div class="network-name">${n.ssid || 'Unknown'}</div>
                                    <div class="network-stats">
                                        Signal: ${n.rssi || 'N/A'} dBm | 
                                        Confidence: ${Math.round(n.confidence * 100)}%
                                    </div>
                                    <div class="network-confidence">
                                        Detected: ${window.Helpers.formatDateTime(n.timestamp)}
                                    </div>
                                </div>
                            `).join('')}
                        </div>
                    </div>
                </div>
            </div>
        `;

        this.insertModal(modalContent);
    },

    displayAnalysisModal(analysis) {
        const modalContent = `
            <div class="modal-overlay" onclick="this.remove()">
                <div class="modal-content" onclick="event.stopPropagation()">
                    <div class="modal-header">
                        <h3>Threat Analysis</h3>
                        <button class="modal-close" onclick="this.parentElement.parentElement.parentElement.remove()">✕</button>
                    </div>
                    <div class="modal-body">
                        <div class="analysis-content">
                            <h4>Security Assessment</h4>
                            <p><strong>Risk Level:</strong> ${analysis.riskLevel}</p>
                            <p><strong>Assessment:</strong> ${analysis.assessment}</p>
                            
                            <h4>Recommendations</h4>
                            <ul>
                                ${analysis.recommendations.map(r => `<li>${r}</li>`).join('')}
                            </ul>
                            
                            <h4>Recent Activity</h4>
                            <p>${analysis.activity}</p>
                        </div>
                    </div>
                </div>
            </div>
        `;

        this.insertModal(modalContent);
    },

    insertModal(modalHTML) {
        const modalElement = document.createElement('div');
        modalElement.innerHTML = modalHTML;
        document.body.appendChild(modalElement.firstElementChild);
        this.ensureModalStyles();
    },

    ensureModalStyles() {
        const existingStyles = document.getElementById('modal-styles');
        if (existingStyles) return;

        const styles = document.createElement('style');
        styles.id = 'modal-styles';
        styles.textContent = `
            .modal-overlay {
                position: fixed;
                top: 0;
                left: 0;
                right: 0;
                bottom: 0;
                background: rgba(0, 0, 0, 0.8);
                display: flex;
                align-items: center;
                justify-content: center;
                z-index: 10000;
                font-family: 'Consolas', monospace;
            }
            .modal-content {
                background: linear-gradient(135deg, #34495e 0%, #2c3e50 100%);
                border: 2px solid #00ff88;
                border-radius: 12px;
                max-width: 600px;
                max-height: 80vh;
                overflow: hidden;
                box-shadow: 0 20px 60px rgba(0, 0, 0, 0.5);
            }
            .modal-header {
                background: rgba(0, 255, 136, 0.1);
                padding: 20px;
                border-bottom: 1px solid #00ff88;
                display: flex;
                justify-content: space-between;
                align-items: center;
            }
            .modal-header h3 {
                color: #00ff88;
                margin: 0;
                font-size: 1.2rem;
            }
            .modal-close {
                background: none;
                border: 1px solid #e74c3c;
                color: #e74c3c;
                padding: 5px 10px;
                border-radius: 4px;
                cursor: pointer;
                font-family: 'Consolas', monospace;
            }
            .modal-close:hover {
                background: #e74c3c;
                color: white;
            }
            .modal-body {
                padding: 20px;
                color: #ecf0f1;
            }
            .detection-item, .network-detail-item {
                padding: 15px;
                margin-bottom: 10px;
                background: rgba(0, 0, 0, 0.3);
                border-radius: 8px;
                border-left: 3px solid #00ff88;
            }
            .detection-item .threat {
                color: #e74c3c;
                font-weight: bold;
            }
            .detection-item .safe {
                color: #00ff88;
                font-weight: bold;
            }
            .network-name {
                font-weight: bold;
                color: #00bcd4;
                margin-bottom: 5px;
            }
            .network-stats, .network-confidence {
                font-size: 0.9rem;
                color: #bdc3c7;
                margin-bottom: 3px;
            }
            .analysis-content h4 {
                color: #00ff88;
                margin: 15px 0 10px 0;
            }
            .analysis-content ul {
                margin-left: 20px;
            }
            .analysis-content li {
                margin-bottom: 5px;
                color: #bdc3c7;
            }
        `;
        document.head.appendChild(styles);
    },

    // ============================================================
    // ANALYSIS HELPERS (FROM YOUR ORIGINAL CODE)
    // ============================================================
    generateThreatAnalysis(stats) {
        const riskLevel = this.calculateRiskLevel(stats);
        const assessment = this.generateAssessment(stats, riskLevel);
        const recommendations = this.generateRecommendations(riskLevel);
        const activity = this.generateActivitySummary(stats);

        return { riskLevel, assessment, recommendations, activity };
    },

    calculateRiskLevel(stats) {
        const rogue = stats.rogue_detected || 0;
        const total = stats.total_scanned || 0;
        const rate = total > 0 ? (rogue / total) * 100 : 0;

        if (rate > 15) return 'HIGH';
        if (rate > 5) return 'MEDIUM';
        return 'LOW';
    },

    generateAssessment(stats, riskLevel) {
        const rate = stats.rogue_rate || 0;

        if (riskLevel === 'HIGH') {
            return `High threat environment detected. ${rate}% threat rate indicates potential security compromises or active attacks.`;
        } else if (riskLevel === 'MEDIUM') {
            return `Moderate security concern. ${rate}% threat rate suggests some suspicious network activity.`;
        }

        return `Network environment appears secure. ${rate}% threat rate is within normal parameters.`;
    },

    generateRecommendations(riskLevel) {
        const baseRecommendations = [
            'Monitor network activity regularly',
            'Keep security systems updated',
            'Educate users about WiFi security'
        ];

        if (riskLevel === 'HIGH') {
            return [
                'IMMEDIATE: Investigate detected rogue access points',
                'Block suspicious MAC addresses',
                'Increase scanning frequency',
                'Review network access policies',
                ...baseRecommendations
            ];
        } else if (riskLevel === 'MEDIUM') {
            return [
                'Investigate flagged networks',
                'Review encryption standards',
                'Consider network segmentation',
                ...baseRecommendations
            ];
        }

        return baseRecommendations;
    },

    generateActivitySummary(stats) {
        const total = stats.total_scanned || 0;
        const rogue = stats.rogue_detected || 0;

        if (total === 0) {
            return 'No network scanning activity detected. Consider running a network scan to assess your environment.';
        }

        return `Recent activity: ${total} networks analyzed, ${rogue} threats identified. System is actively monitoring your network environment.`;
    },

    getCurrentStats() {
        return {
            total_scanned: parseInt(document.getElementById('total-scanned')?.textContent.replace(/,/g, '') || '0'),
            rogue_detected: parseInt(document.getElementById('rogue-detected')?.textContent.replace(/,/g, '') || '0'),
            legitimate_aps: parseInt(document.getElementById('legitimate-aps')?.textContent.replace(/,/g, '') || '0'),
            rogue_rate: parseFloat(document.getElementById('rogue-rate')?.textContent?.replace('%', '') || '0')
        };
    },

    showStatCardTooltip(card) {
        const statType = this.getStatType(card);
        const tooltipText = this.getTooltipText(statType);

        if (tooltipText) {
            const tooltip = document.createElement('div');
            tooltip.className = 'stat-tooltip';
            tooltip.textContent = tooltipText;
            tooltip.style.cssText = `
                position: absolute;
                background: rgba(0, 0, 0, 0.9);
                color: #ecf0f1;
                padding: 8px 12px;
                border-radius: 4px;
                font-size: 0.8rem;
                font-family: 'Consolas', monospace;
                z-index: 1000;
                pointer-events: none;
                border: 1px solid #00ff88;
                max-width: 200px;
                word-wrap: break-word;
            `;

            card.appendChild(tooltip);

            setTimeout(() => {
                tooltip.style.top = '-40px';
                tooltip.style.left = '50%';
                tooltip.style.transform = 'translateX(-50%)';
            }, 0);
        }
    },

    hideStatCardTooltip(card) {
        const tooltip = card.querySelector('.stat-tooltip');
        if (tooltip) tooltip.remove();
    },

    getTooltipText(statType) {
        const tooltips = {
            total: 'Total networks analyzed by the system. Click for detailed history.',
            rogue: 'Potentially malicious networks detected. Click for threat details.',
            safe: 'Legitimate networks identified. Click for network list.',
            rate: 'Percentage of threats vs total networks. Click for analysis.'
        };

        return tooltips[statType];
    },

    // ============================================================
    // KEYBOARD SHORTCUTS (FROM YOUR ORIGINAL CODE)
    // ============================================================
    setupKeyboardShortcuts() {
        document.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key === 'r') {
                e.preventDefault();
                this.refreshAllData();
            }

            if ((e.ctrlKey || e.metaKey) && e.key === 's') {
                e.preventDefault();
                const scanButton = document.getElementById('scan-button');
                if (scanButton && !scanButton.disabled) {
                    scanButton.click();
                }
            }

            if (e.key === 'Escape') {
                const modals = document.querySelectorAll('.modal-overlay');
                modals.forEach(modal => modal.remove());
            }
        });
    },

    setupGlobalHandlers() {
        window.addEventListener('error', (e) => {
            window.Helpers.logError('Global error', e.error);
        });

        window.addEventListener('unhandledrejection', (e) => {
            window.Helpers.logError('Unhandled promise rejection', e.reason);
        });
    },

    // ============================================================
    // MANUAL REFRESH
    // ============================================================
    async refreshAllData() {
        if (this.isLoading) return;

        this.isLoading = true;
        window.Helpers.showNotification('Refreshing dashboard data...', 'info', 2000);

        try {
            await this.loadAllData();
            window.Helpers.showNotification('Dashboard updated successfully', 'success', 2000);
        } catch (error) {
            window.Helpers.logError('Failed to refresh dashboard', error);
            window.Helpers.showNotification('Failed to refresh dashboard', 'error');
        } finally {
            this.isLoading = false;
        }
    },

    updateLastRefreshTime() {
        this.lastUpdateTime = new Date().toLocaleTimeString();

        const indicators = document.querySelectorAll('.last-update-time');
        indicators.forEach(indicator => {
            indicator.textContent = `Last updated: ${this.lastUpdateTime}`;
        });
    },

    // ============================================================
    // CLEANUP
    // ============================================================
    destroy() {
        this.stopAutoRefresh();
        if (window.Charts) {
            window.Charts.destroyCharts();
        }
        this.initialized = false;
        console.log('📊 Dashboard destroyed');
    }
};

// Backward compatibility - keep DashboardComponent reference
window.DashboardComponent = window.Dashboard;

// Auto-initialize when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    setTimeout(() => {
        if (window.Dashboard && !window.Dashboard.initialized) {
            window.Dashboard.init();
        }
    }, 1000);
});

// Reinitialize when navigating back to dashboard
window.addEventListener('hashchange', () => {
    if (window.location.hash === '#dashboard' || window.location.hash === '') {
        setTimeout(() => {
            if (window.Dashboard && !window.Dashboard.initialized) {
                window.Dashboard.init();
            } else if (window.Dashboard) {
                window.Dashboard.loadAllData();
            }
        }, 100);
    }
});

// Cleanup on page unload
window.addEventListener('beforeunload', () => {
    if (window.Dashboard) {
        window.Dashboard.destroy();
    }
});
