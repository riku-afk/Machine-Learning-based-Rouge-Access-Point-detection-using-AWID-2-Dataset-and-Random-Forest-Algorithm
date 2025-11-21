window.AlertManager = {
    alerts: [],
    currentPage: 1,
    perPage: 25,
    totalPages: 0,
    totalResults: 0,
    filters: {
        unresolved_only: false,
        severity: null
    },

    // Initialize alert manager
    async init() {
        await this.loadAlerts();
        this.setupEventListeners();
        window.Helpers.debug('Alert Manager with Pagination initialized');
    },

    // Setup event listeners
    setupEventListeners() {
        // Filter controls
        const severityFilter = document.getElementById('alert-severity-filter');
        const statusFilter = document.getElementById('alert-status-filter');

        if (severityFilter) {
            severityFilter.addEventListener('change', (e) => {
                this.filters.severity = e.target.value === 'all' ? null : e.target.value;
                this.currentPage = 1;
                this.loadAlerts();
            });
        }

        if (statusFilter) {
            statusFilter.addEventListener('change', (e) => {
                const value = e.target.value;

                // Reset status filters
                this.filters.unresolved_only = false;
                this.filters.read_only = false;

                // Set the appropriate filter
                if (value === 'unresolved') {
                    this.filters.unresolved_only = true;
                } else if (value === 'read') {
                    this.filters.read_only = true;
                }
                // 'all' means both are false

                this.currentPage = 1;
                this.loadAlerts();
            });
        }
    },


    // Load alerts from server with pagination
    async loadAlerts(page = null) {
        if (page !== null) {
            this.currentPage = page;
        }

        try {
            // Build query parameters
            const params = new URLSearchParams({
                page: this.currentPage,
                per_page: this.perPage,
            });

            // Add filter parameters
            if (this.filters.unresolved_only) {
                params.append('unresolved_only', 'true');
            }
            if (this.filters.read_only) {
                params.append('read_only', 'true');
            }
            if (this.filters.severity) {
                params.append('severity', this.filters.severity);
            }

            // Fetch paginated alerts
            const response = await window.API.authManager.authenticatedFetch(
                `/api/alerts?${params.toString()}`
            );

            const data = await response.json();

            if (data.error) {
                throw new Error(data.error);
            }

            this.alerts = data.alerts || [];
            this.updatePaginationInfo(data.pagination);
            this.renderAlerts();
            this.renderPaginationControls();

            if (window.location.hash === '#notifications' && window.NotificationIndicator) {
                setTimeout(() => {
                    window.NotificationIndicator.markAllAsRead();
                }, 2000);
            }

        } catch (error) {
            window.Helpers.logError('Failed to load alerts', error);
            this.renderError('Failed to load alerts. Please try again.');
        }
    },

    // Update pagination information
    updatePaginationInfo(pagination) {
        this.currentPage = pagination.page;
        this.totalPages = pagination.total_pages;
        this.totalResults = pagination.total_results;
        this.perPage = pagination.per_page;
    },

    // Add new alert (from WebSocket)
    addAlert(alert) {
        // Only add to current view if on page 1
        if (this.currentPage === 1) {
            this.alerts.unshift(alert);

            // Remove last item if we exceed per_page
            if (this.alerts.length > this.perPage) {
                this.alerts.pop();
            }

            this.totalResults++;
            this.renderAlerts();
        }

        // Show notification
        window.Helpers.showNotification(
            `New alert: ${alert.message}`,
            alert.severity === 'high' ? 'error' : 'warning',
            5000
        );

        window.Helpers.debug('Alert added', alert);
    },

    // Mark alert as resolved
    async markAsResolved(alertId) {
        try {
            const response = await window.API.authManager.authenticatedFetch(
                `/api/alerts/${alertId}/resolve`,
                { method: 'POST' }
            );

            const data = await response.json();

            if (data.success) {
                const alert = this.alerts.find(a => a.id === alertId);
                if (alert) {
                    alert.resolved = true;
                    alert.is_read = 1;
                }

                window.Helpers.showNotification(
                    'Alert marked as read',
                    'success',
                    3000
                );
                await this.loadAlerts();

                if (window.NotificationIndicator) {
                    window.NotificationIndicator.loadUnreadCount();
                }
            } else {
                throw new Error(data.error || 'Failed to resolve alert');
            }

        } catch (error) {
            window.Helpers.logError('Failed to resolve alert', error);
            window.Helpers.showNotification(
                'Failed to resolve alert',
                'error',
                3000
            );
        }
    },

    // Remove/delete alert
    async removeAlert(alertId) {
        if (!confirm('Are you sure you want to delete this alert?')) {
            return;
        }

        try {
            const response = await window.API.authManager.authenticatedFetch(
                `/api/alerts/${alertId}`,
                { method: 'DELETE' }
            );

            const data = await response.json();

            if (data.success) {
                // Reload current page
                await this.loadAlerts();

                window.Helpers.showNotification(
                    'Alert deleted successfully',
                    'success',
                    3000
                );
            } else {
                throw new Error(data.error || 'Failed to delete alert');
            }

        } catch (error) {
            window.Helpers.logError('Failed to delete alert', error);
            window.Helpers.showNotification(
                'Failed to delete alert',
                'error',
                3000
            );
        }
    },

    // Bulk resolve unresolved alerts on current page
    async bulkResolveCurrentPage() {
        const unresolvedIds = this.alerts
            .filter(a => !a.resolved)
            .map(a => a.id);

        if (unresolvedIds.length === 0) {
            window.Helpers.showNotification(
                'No unresolved alerts on this page',
                'info',
                3000
            );
            return;
        }

        if (!confirm(`Mark ${unresolvedIds.length} alerts as read?`)) {
            return;
        }

        try {
            const response = await window.API.authManager.authenticatedFetch(
                '/api/alerts/bulk-resolve',
                {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ alert_ids: unresolvedIds })
                }
            );

            const data = await response.json();

            if (data.success) {
                await this.loadAlerts();

                window.Helpers.showNotification(
                    `${data.affected} alerts marked as resolved`,
                    'success',
                    3000
                );
            } else {
                throw new Error(data.error || 'Failed to bulk resolve alerts');
            }

        } catch (error) {
            window.Helpers.logError('Failed to bulk resolve alerts', error);
            window.Helpers.showNotification(
                'Failed to bulk resolve alerts',
                'error',
                3000
            );
        }
    },

    // Render alerts in UI
    renderAlerts() {
        const container = document.getElementById('alerts-container');
        if (!container) return;

        if (this.alerts.length === 0) {
            container.innerHTML = `
                <div class="alerts-empty-state">
                    <div class="empty-icon">📭 No Alerts</div>
                    <div class="empty-message">No alerts match your current filters</div>
                </div>
            `;
            return;
        }

        const alertsHTML = this.alerts.map(alert => this.createAlertHTML(alert)).join('');

        container.innerHTML = `
            <div class="alerts-header">
                <div class="alerts-stats">
                    Showing ${this.alerts.length} of ${this.totalResults} alerts
                </div>
                <button class="btn btn-secondary" onclick="window.AlertManager.bulkResolveCurrentPage()">
                    ✓ Mark all as read
                </button>
            </div>
            <div class="alerts-list">
                ${alertsHTML}
            </div>
        `;
    },

    // Create HTML for individual alert
    createAlertHTML(alert) {
        const severityClass = `alert-severity-${alert.severity || 'medium'}`;
        const resolvedClass = alert.resolved ? 'alert-resolved' : '';
        const packetData = alert.packet_data || {};

        // Determine attack type class based on message
        const message = (alert.message || '').toLowerCase();
        let attackTypeClass = 'alert-type-normal';

        if (message.includes('injection')) {
            attackTypeClass = 'alert-type-injection';
        } else if (message.includes('impersonation') || message.includes('evil twin')) {
            attackTypeClass = 'alert-type-impersonation';
        } else if (message.includes('deauth') || message.includes('deauthentication') || message.includes('flooding')) {
            attackTypeClass = 'alert-type-deauth';
        }

        const bssid = packetData.bssid || alert.ssid || 'Unknown';
        const sourceMac = packetData.source_mac;
        const destMac = packetData.dest_mac;
        const signalStrength = packetData.signal_strength || alert.rssi || 'N/A';
        const frameLength = packetData.frame_length || 'N/A';

        const severityIcon = {
            'high': '🔴',
            'medium': '🟡',
            'low': '🟢'
        }[alert.severity] || '⚪';

        const formatMac = (mac) => {
            if (!mac || mac === 'N/A' || mac === 'null' || mac === null || mac === 'Unknown BSSID') {
                return 'N/A';
            }

            if (typeof mac === 'string' && mac.includes(':')) {
                return mac.toUpperCase();
            }

            if (typeof mac === 'number' || (!isNaN(mac))) {
                try {
                    const num = Math.abs(parseInt(mac));
                    if (num === 0) return 'N/A';
                    const hex = num.toString(16).padStart(12, '0').slice(-12);
                    return hex.match(/.{2}/g).join(':').toUpperCase();
                } catch (e) {
                    console.error('MAC format error:', e);
                    return 'N/A';
                }
            }

            return String(mac).toUpperCase();
        };

        return `
        <div class="alert-item ${severityClass} ${resolvedClass} ${attackTypeClass}" data-alert-id="${alert.id}">
            <div class="alert-header">
                <span class="alert-severity-icon">${severityIcon}</span>
                <span class="alert-time">${window.Helpers.formatDateTime(alert.timestamp)}</span>
                ${alert.resolved ? '<span class="alert-resolved-badge">READ</span>' : ''}
            </div>
            
            <div class="alert-message">${alert.message}</div>
            
            <div class="alert-details-basic" onclick="window.AlertManager.toggleDetails('${alert.id}')">
                ${alert.detection_id ? `Detection ID: ${alert.detection_id} | ` : ''}
                Confidence: ${(alert.confidence * 100).toFixed(1)}% |
                Type: ${alert.alert_type || 'detection'}
                <span class="dropdown-arrow" id="arrow-${alert.id}">▼</span>
            </div>
            
            <div class="alert-details-expanded" id="details-${alert.id}">
                <div>
                    <strong>BSSID:</strong> ${formatMac(bssid)}<br>
                    <strong>Source MAC:</strong> ${formatMac(sourceMac)}<br>
                    <strong>Dest MAC:</strong> ${formatMac(destMac)}<br>
                    <strong>Signal Strength:</strong> ${signalStrength}<br>
                    <strong>Frame Length:</strong> ${frameLength}
                </div>
            </div>
            
            <div class="alert-actions">
                ${!alert.resolved ? `
                    <button class="alert-action-btn alert-resolve-btn" 
                            onclick="window.AlertManager.markAsResolved('${alert.id}')">
                        ✓ Mark as Read
                    </button>
                ` : ''}
            </div>
        </div>
    `;
    },

    toggleDetails(alertId) {
        const detailsElement = document.getElementById(`details-${alertId}`);
        const arrowElement = document.getElementById(`arrow-${alertId}`);

        if (detailsElement && arrowElement) {
            detailsElement.classList.toggle('show');
            arrowElement.classList.toggle('rotated');
        }
    },

    // Render pagination controls
    renderPaginationControls() {
        const container = document.getElementById('alerts-pagination');
        if (!container) {
            // Create pagination container if it doesn't exist
            const alertsContainer = document.getElementById('alerts-container');
            if (alertsContainer && alertsContainer.parentElement) {
                const paginationDiv = document.createElement('div');
                paginationDiv.id = 'alerts-pagination';
                paginationDiv.className = 'pagination-controls';
                alertsContainer.parentElement.appendChild(paginationDiv);
            } else {
                return;
            }
        }

        if (this.totalPages <= 1) {
            container.innerHTML = '';
            return;
        }

        const pages = this.generatePageNumbers();

        container.innerHTML = `
            <div class="pagination">
                <button class="pagination-btn" 
                        onclick="window.AlertManager.loadAlerts(1)"
                        ${this.currentPage === 1 ? 'disabled' : ''}>
                    ⏮ First
                </button>
                
                <button class="pagination-btn" 
                        onclick="window.AlertManager.loadAlerts(${this.currentPage - 1})"
                        ${this.currentPage === 1 ? 'disabled' : ''}>
                    ◀ Prev
                </button>
                
                ${pages.map(page => {
            if (page === '...') {
                return '<span class="pagination-ellipsis">...</span>';
            }
            return `
                        <button class="pagination-btn ${page === this.currentPage ? 'active' : ''}"
                                onclick="window.AlertManager.loadAlerts(${page})">
                            ${page}
                        </button>
                    `;
        }).join('')}
                
                <button class="pagination-btn" 
                        onclick="window.AlertManager.loadAlerts(${this.currentPage + 1})"
                        ${this.currentPage === this.totalPages ? 'disabled' : ''}>
                    Next ▶
                </button>
                
                <button class="pagination-btn" 
                        onclick="window.AlertManager.loadAlerts(${this.totalPages})"
                        ${this.currentPage === this.totalPages ? 'disabled' : ''}>
                    Last ⏭
                </button>
            </div>
            
            <div class="pagination-info">
                Page ${this.currentPage} of ${this.totalPages} 
                (${this.totalResults} total alerts)
            </div>
        `;
    },

    // Generate page numbers for pagination
    generatePageNumbers() {
        const pages = [];
        const maxVisible = 7;

        if (this.totalPages <= maxVisible) {
            for (let i = 1; i <= this.totalPages; i++) {
                pages.push(i);
            }
        } else {
            pages.push(1);

            if (this.currentPage > 3) {
                pages.push('...');
            }

            const start = Math.max(2, this.currentPage - 1);
            const end = Math.min(this.totalPages - 1, this.currentPage + 1);

            for (let i = start; i <= end; i++) {
                pages.push(i);
            }

            if (this.currentPage < this.totalPages - 2) {
                pages.push('...');
            }

            pages.push(this.totalPages);
        }

        return pages;
    },

    // Render error message
    renderError(message) {
        const container = document.getElementById('alerts-container');
        if (!container) return;

        container.innerHTML = `
            <div class="alerts-error-state">
                <div class="error-icon">❌ Error</div>
                <div class="error-message">${message}</div>
                <button class="btn" onclick="window.AlertManager.loadAlerts()">
                    🔄 Retry
                </button>
            </div>
        `;
    },

    // Get alert statistics
    getStats() {
        return {
            total: this.totalResults,
            currentPage: this.currentPage,
            totalPages: this.totalPages,
            unresolved: this.alerts.filter(a => !a.resolved).length,
            high: this.alerts.filter(a => a.severity === 'high').length,
            medium: this.alerts.filter(a => a.severity === 'medium').length,
            low: this.alerts.filter(a => a.severity === 'low').length
        };
    },

    // Export current page alerts to JSON
    exportAlerts() {
        const dataStr = JSON.stringify(this.alerts, null, 2);
        const dataBlob = new Blob([dataStr], { type: 'application/json' });

        const link = document.createElement('a');
        link.href = URL.createObjectURL(dataBlob);
        link.download = `security_alerts_page${this.currentPage}_${new Date().toISOString().split('T')[0]}.json`;
        link.click();
    }
};