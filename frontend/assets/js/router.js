// Router for multi-page navigation
window.Router = {
    currentPage: 'dashboard',
    pages: ['dashboard', 'networks', 'upload', 'notifications', 'audit-logs'],
    initialized: false,

    // Initialize router
    init() {
        if (this.initialized) return;

        this.setupEventListeners();
        this.handleInitialRoute();
        this.initialized = true;

        window.Helpers.debug('Router initialized');
    },

    // Setup event listeners
    setupEventListeners() {
        // Handle menu item clicks
        document.addEventListener('click', (e) => {
            const menuItem = e.target.closest('.menu-item');
            if (menuItem) {
                e.preventDefault();
                const page = menuItem.getAttribute('data-page');
                if (page) {
                    this.navigateTo(page);
                }
            }
        });

        // Handle browser back/forward buttons
        window.addEventListener('popstate', (e) => {
            const page = e.state?.page || this.getPageFromHash();
            this.showPage(page, false); // Don't push to history
        });

        // Handle sidebar toggle
        const sidebarToggle = document.getElementById('sidebar-toggle');
        if (sidebarToggle) {
            sidebarToggle.addEventListener('click', () => {
                this.toggleSidebar();
            });
        }
    },

    // Handle initial route
    handleInitialRoute() {
        const initialPage = this.getPageFromHash() || 'dashboard';
        this.showPage(initialPage, true); // Push to history
    },

    // Get page from URL hash
    getPageFromHash() {
        const hash = window.location.hash.substring(1); // Remove #
        return this.pages.includes(hash) ? hash : null;
    },

    // Navigate to a specific page
    navigateTo(page) {
        if (!this.pages.includes(page)) {
            window.Helpers.logError('Invalid page', page);
            return;
        }

        this.showPage(page, true); // Push to history
    },

    // Show specific page
    showPage(page, updateHistory = true) {
        if (!page || !this.pages.includes(page)) {
            page = 'dashboard';
        }

        // Don't do anything if already on the same page
        if (this.currentPage === page && !updateHistory) {
            return;
        }

        // Hide all pages
        document.querySelectorAll('.page').forEach(pageElement => {
            pageElement.classList.remove('active');
        });

        // Show target page
        const targetPage = document.getElementById(`${page}-page`);
        if (targetPage) {
            targetPage.classList.add('active');
        }

        // Update menu active state
        this.updateMenuActiveState(page);

        // Update URL hash if needed
        if (updateHistory) {
            const newUrl = `#${page}`;
            if (window.location.hash !== newUrl) {
                window.history.pushState({ page }, '', newUrl);
            }
        }

        // Call page-specific initialization
        this.initializePage(page);

        // Update current page
        this.currentPage = page;

        window.Helpers.debug(`Navigated to page: ${page}`);
    },

    // Update menu active state
    updateMenuActiveState(activePage) {
        // Remove active class from all menu items
        document.querySelectorAll('.menu-item').forEach(item => {
            item.classList.remove('active');
        });

        // Add active class to current page menu item
        const activeMenuItem = document.querySelector(`.menu-item[data-page="${activePage}"]`);
        if (activeMenuItem) {
            activeMenuItem.classList.add('active');
        }
    },

    // Initialize page-specific functionality
    initializePage(page) {
        switch (page) {
            case 'dashboard':
                this.initDashboardPage();
                break;
            case 'networks':
                this.initNetworksPage();
                break;
            case 'upload':
                this.initUploadPage();
                break;
            case 'notifications':
                this.initNotificationsPage();
                break;
            case 'audit-logs':
                this.initAuditLogsPage();
                break;
        }
    },

    // Dashboard page initialization
    initDashboardPage() {
        // Dashboard functionality is already initialized in main.js
        // Just refresh data if needed
        if (window.Dashboard && window.Dashboard.initialized) {
            window.Dashboard.loadStats();
            window.Dashboard.loadChartData();
            window.Dashboard.loadPerformanceMetrics();
        }
    },

    // Networks page initialization
    initNetworksPage() {
        // Initialize network scanner if not already done
        if (window.NetworkScanner && !window.NetworkScanner.initialized) {
            window.NetworkScanner.init();
        }

        // Reset scan results display
        this.resetScanResults();
    },

    // Upload page initialization
    initUploadPage() {
        // File upload functionality is already set up
        // Clear previous results if needed
        const uploadResults = document.getElementById('upload-results');
        if (uploadResults && uploadResults.children.length > 1) {
            // Keep the default message, clear actual results
            uploadResults.innerHTML = `
                <div style="text-align: center; color: #7f8c8d; font-family: 'Consolas', monospace; padding: 20px;">
                    Upload a dataset to see analysis results here.
                </div>
            `;
        }
    },

    // Notifications page initialization
    initNotificationsPage() {
        this.loadAlertStats();
        this.setupAlertControls();

        // Load alerts with current filters
        this.filterAlerts();
    },

    // Audit logs page initialization
    initAuditLogsPage() {
        this.loadTrainingLogs();
        this.loadSystemActivity();
        this.setupLogControls();
    },

    // Reset scan results
    resetScanResults() {
        const scanResults = document.getElementById('scan-results');
        if (scanResults) {
            scanResults.innerHTML = `
                <div style="text-align: center; color: #7f8c8d; font-family: 'Consolas', monospace; padding: 20px;">
                    No scan results yet. Start a network scan to see detected WiFi networks.
                </div>
            `;
        }

        // Reset summary stats
        const summaryElements = {
            'scanned-networks': '0',
            'analyzed-networks': '0',
            'threat-networks': '0',
            'safe-networks': '0'
        };

        Object.entries(summaryElements).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value;
            }
        });
    },

    // Load alert statistics
    async loadAlertStats() {
        try {
            const data = await window.API.getAlerts(100); // Get more for stats
            const alerts = data.alerts || [];

            // Calculate stats
            const now = new Date();
            const oneDayAgo = new Date(now.getTime() - 24 * 60 * 60 * 1000);

            const stats = {
                total: alerts.length,
                unresolved: alerts.filter(a => !a.resolved).length,
                high: alerts.filter(a => a.severity === 'high').length,
                recent: alerts.filter(a => new Date(a.timestamp) > oneDayAgo).length
            };

            // Update UI
            const statElements = {
                'total-alerts': stats.total,
                'unresolved-alerts': stats.unresolved,
                'high-severity-alerts': stats.high,
                'recent-alerts': stats.recent
            };

            Object.entries(statElements).forEach(([id, value]) => {
                const element = document.getElementById(id);
                if (element) {
                    element.textContent = value;
                }
            });

        } catch (error) {
            window.Helpers.logError('Failed to load alert stats', error);
        }
    },

    // Setup alert controls
    setupAlertControls() {
        const severityFilter = document.getElementById('severity-filter');
        const statusFilter = document.getElementById('status-filter');
        const refreshBtn = document.getElementById('refresh-alerts');
        const clearBtn = document.getElementById('clear-alerts');
        const exportBtn = document.getElementById('export-alerts');

        if (severityFilter) {
            severityFilter.addEventListener('change', () => this.filterAlerts());
        }

        if (statusFilter) {
            statusFilter.addEventListener('change', () => this.filterAlerts());
        }

        if (refreshBtn) {
            refreshBtn.addEventListener('click', () => {
                this.loadAlertStats();
                this.filterAlerts();
            });
        }

        if (clearBtn) {
            clearBtn.addEventListener('click', () => {
                if (confirm('Are you sure you want to clear all alerts?')) {
                    window.AlertManager?.clearAllAlerts();
                    this.loadAlertStats();
                }
            });
        }

        if (exportBtn) {
            exportBtn.addEventListener('click', () => {
                window.AlertManager?.exportAlerts();
            });
        }
    },

    // Filter alerts based on controls
    async filterAlerts() {
        const severityFilter = document.getElementById('severity-filter')?.value || 'all';
        const statusFilter = document.getElementById('status-filter')?.value || 'active';

        try {
            const data = await window.API.getAlerts(50);
            let filteredAlerts = data.alerts || [];

            // Apply filters
            if (severityFilter !== 'all') {
                filteredAlerts = filteredAlerts.filter(alert => alert.severity === severityFilter);
            }

            if (statusFilter === 'active') {
                filteredAlerts = filteredAlerts.filter(alert => !alert.resolved);
            } else if (statusFilter === 'resolved') {
                filteredAlerts = filteredAlerts.filter(alert => alert.resolved);
            }

            // Update alerts display
            if (window.AlertManager) {
                window.AlertManager.alerts = filteredAlerts;
                window.AlertManager.renderAlerts();
            }

        } catch (error) {
            window.Helpers.logError('Failed to filter alerts', error);
        }
    },

    // Load training logs
    async loadTrainingLogs() {
        const trainingLogsContainer = document.getElementById('training-logs');
        if (!trainingLogsContainer) return;

        try {
            // Try to fetch training logs from API
            // For now, we'll show sample data
            const logs = this.generateSampleTrainingLogs();

            trainingLogsContainer.innerHTML = logs.map(log => `
                <div class="log-entry">
                    <span class="log-timestamp">[${log.timestamp}]</span>
                    <span class="log-level log-${log.level}">${log.level.toUpperCase()}</span>
                    <span class="log-message">${log.message}</span>
                </div>
            `).join('');

        } catch (error) {
            trainingLogsContainer.innerHTML = `
                <div style="color: #e74c3c; text-align: center; padding: 20px;">
                    Failed to load training logs: ${error.message}
                </div>
            `;
        }
    },

    // Generate sample training logs (replace with real API call)
    generateSampleTrainingLogs() {
        const now = new Date();
        return [
            {
                timestamp: new Date(now.getTime() - 5 * 60 * 1000).toLocaleString(),
                level: 'info',
                message: 'Model training completed successfully - Random Forest: 94.2% accuracy'
            },
            {
                timestamp: new Date(now.getTime() - 10 * 60 * 1000).toLocaleString(),
                level: 'info',
                message: 'Decision Tree training completed - Accuracy: 91.8%'
            },
            {
                timestamp: new Date(now.getTime() - 15 * 60 * 1000).toLocaleString(),
                level: 'info',
                message: 'Dataset preprocessing completed - 1,543 records processed'
            },
            {
                timestamp: new Date(now.getTime() - 20 * 60 * 1000).toLocaleString(),
                level: 'warning',
                message: 'Feature selection: 12 of 25 features selected for training'
            },
            {
                timestamp: new Date(now.getTime() - 25 * 60 * 1000).toLocaleString(),
                level: 'info',
                message: 'Training session initialized with hyperparameter optimization'
            }
        ];
    },

    // Load system activity
    loadSystemActivity() {
        const activityElements = {
            'last-training': this.formatRelativeTime(new Date(Date.now() - 5 * 60 * 1000)),
            'training-count': '47',
            'system-uptime': this.formatUptime(Date.now() - 2 * 24 * 60 * 60 * 1000),
            'last-scan': this.formatRelativeTime(new Date(Date.now() - 15 * 60 * 1000))
        };

        Object.entries(activityElements).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value;
            }
        });
    },

    // Setup log controls
    setupLogControls() {
        const logLevelFilter = document.getElementById('log-level-filter');
        const refreshLogsBtn = document.getElementById('refresh-logs');
        const exportLogsBtn = document.getElementById('export-logs');

        if (logLevelFilter) {
            logLevelFilter.addEventListener('change', () => {
                this.filterTrainingLogs();
            });
        }

        if (refreshLogsBtn) {
            refreshLogsBtn.addEventListener('click', () => {
                this.loadTrainingLogs();
            });
        }

        if (exportLogsBtn) {
            exportLogsBtn.addEventListener('click', () => {
                this.exportLogs();
            });
        }
    },

    // Filter training logs
    filterTrainingLogs() {
        const level = document.getElementById('log-level-filter')?.value || 'all';
        const logEntries = document.querySelectorAll('#training-logs .log-entry');

        logEntries.forEach(entry => {
            const logLevel = entry.querySelector('.log-level').textContent.toLowerCase();

            if (level === 'all' || logLevel === level) {
                entry.style.display = 'block';
            } else {
                entry.style.display = 'none';
            }
        });
    },

    // Export logs
    exportLogs() {
        const logEntries = Array.from(document.querySelectorAll('#training-logs .log-entry'));
        const logs = logEntries.map(entry => {
            const timestamp = entry.querySelector('.log-timestamp').textContent;
            const level = entry.querySelector('.log-level').textContent;
            const message = entry.querySelector('.log-message').textContent;
            return `${timestamp} ${level} ${message}`;
        }).join('\n');

        const blob = new Blob([logs], { type: 'text/plain' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `training_logs_${new Date().toISOString().split('T')[0]}.txt`;
        a.click();
        URL.revokeObjectURL(url);
    },

    // Toggle sidebar
    toggleSidebar() {
        const sidebar = document.getElementById('sidebar');
        if (sidebar) {
            sidebar.classList.toggle('collapsed');
        }
    },

    // Format relative time
    formatRelativeTime(date) {
        const now = new Date();
        const diff = now - date;
        const minutes = Math.floor(diff / (1000 * 60));
        const hours = Math.floor(minutes / 60);
        const days = Math.floor(hours / 24);

        if (minutes < 1) return 'Just now';
        if (minutes < 60) return `${minutes}m ago`;
        if (hours < 24) return `${hours}h ago`;
        return `${days}d ago`;
    },

    // Format uptime
    formatUptime(startTime) {
        const now = Date.now();
        const diff = now - startTime;
        const days = Math.floor(diff / (1000 * 60 * 60 * 24));
        const hours = Math.floor((diff % (1000 * 60 * 60 * 24)) / (1000 * 60 * 60));
        const minutes = Math.floor((diff % (1000 * 60 * 60)) / (1000 * 60));

        return `${days}d ${hours}h ${minutes}m`;
    }
};