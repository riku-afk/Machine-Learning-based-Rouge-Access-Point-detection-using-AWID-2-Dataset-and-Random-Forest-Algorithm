window.Dashboard = {
    initialized: false,
    refreshIntervals: {},
    currentUploadId: null,
    currentPagination: null,
    isLoadingPage: false,
    isInitialLoad: true,
    isUploading: false,
    currentUploadFile: null,

    paginationState: {
        batchId: null,
        currentPage: 1,
        totalPages: 0,
        filename: null
    },

    // Initialize the dashboard
    async init() {
        if (this.initialized) {
            console.log('Dashboard already initialized, forcing refresh...');
            this.forceComponentRefresh();
            return;
        }

        console.log('🚀 Dashboard: Starting initialization...');

        try {
            const isAuthenticated = await window.API.authManager.checkAuth();
            if (!isAuthenticated) {
                return;
            }
        } catch (error) {
            console.error('Authentication check failed:', error);
            window.location.href = '/login';
            return;
        }

        // Continue with initialization
        this.loadInitialData();

        // FIX: Load initial data ONCE, before WebSocket connects
        console.log('📊 Dashboard: Loading initial data (ONCE)...');
        await this.loadInitialData();

        // FIX: Setup intervals AFTER initial load, don't fire immediately
        this.setupRefreshIntervals();

        this.setupFileUpload();
        this.initializePaginationState();
        this.restorePaginationState();

        // Ensure charts are initialized
        if (window.Charts && !window.Charts.trendChart) {
            console.log('Charts not initialized, initializing now...');
            window.Charts.init();
        }

        this.initialized = true;
        this.isInitialLoad = false;  // ← Mark initial load complete

        window.Helpers.debug('✅ Dashboard initialized successfully');
        window.Helpers.showAuthNotification('Authentication successful', 'success');
    },

    // Initialize pagination state properly
    initializePaginationState: function () {
        console.log('🔄 Initializing pagination state...');
        this.paginationState = {
            uploadId: null,
            batchId: null,
            currentPage: 1,
            totalPages: 0,
            totalResults: 0,
            filename: null,
            hasActiveResults: false
        };
    },

    // Setup initial state
    loadInitialData: async function () {
        console.log('📊 Dashboard: Loading initial data (ONE TIME)...');

        try {
            await this.loadStats();
            await this.loadPerformanceMetrics();

            setTimeout(async () => {
                await this.loadChartData();
            }, 2000);

            console.log('✅ Initial data loading complete');

            if (window.WebSocketService && !window.WebSocketService.socket) {
                window.WebSocketService.init();
            }

        } catch (error) {
            console.error('❌ Initial data loading failed:', error);
        }
    },

    // ADD this new method to handle delayed chart initialization:
    initializeChartsWithDelay: function () {
        console.log('📊 Dashboard: Initializing charts with delay...');

        const attemptChartInit = (attempt = 1, maxAttempts = 5) => {
            console.log(`📊 Chart initialization attempt ${attempt}/${maxAttempts}`);

            if (typeof Chart === 'undefined') {
                console.log(`⏳ Chart.js not ready, attempt ${attempt}...`);
                if (attempt < maxAttempts) {
                    setTimeout(() => attemptChartInit(attempt + 1, maxAttempts), 1000);
                } else {
                    console.error('❌ Chart.js failed to load after all attempts');
                }
                return;
            }

            if (window.Charts) {
                try {
                    window.Charts.init();
                    console.log('✅ Charts component initialized successfully');
                } catch (error) {
                    console.error('❌ Charts initialization failed:', error);
                }
            } else {
                console.error('❌ Charts component not available');
            }
        };

        setTimeout(() => attemptChartInit(), 500);
    },

    // Load initial data
    loadInitialData: async function () {
        console.log('📊 Dashboard: Loading initial data (ONE TIME)...');

        try {
            // Load data sequentially to avoid race conditions
            await this.loadStats();
            await this.loadAlerts();
            await this.loadPerformanceMetrics();

            // Delay chart data slightly to ensure charts are ready
            setTimeout(async () => {
                console.log('📊 Dashboard: Loading chart data (delayed)...');
                await this.loadChartData();
            }, 2000);

            console.log('✅ Initial data loading complete');

            // ✅ NOW it's safe to initialize WebSocket
            if (window.WebSocketService && !window.WebSocketService.socket) {
                console.log('🔌 Now initializing WebSocket after initial data load...');
                window.WebSocketService.init();
            }

        } catch (error) {
            console.error('❌ Initial data loading failed:', error);
            window.Helpers.showNotification('Failed to load initial data', 'error');
        }
    },

    // Setup refresh intervals
    setupRefreshIntervals: function () {
        console.log('⏰ Setting up refresh intervals...');

        this.refreshIntervals.stats = setInterval(() => {
            console.log('⏰ Auto-refresh: Loading stats...');
            this.loadStats();
        }, window.AppConfig.STATS_REFRESH_INTERVAL);

        this.refreshIntervals.alerts = setInterval(() => {
            console.log('⏰ Auto-refresh: Checking if should load alerts...');

            // ✅ USE URL HASH - This is always reliable!
            const currentHash = window.location.hash;
            console.log('   🔍 Current URL hash:', currentHash);

            // Block if on notifications page
            if (currentHash === '#notifications') {
                console.log('   ⏰ ✋ BLOCKED: User viewing notifications page');
                return;
            }

            console.log('   ⏰ Loading alerts for Dashboard...');
            this.loadAlerts();
        }, window.AppConfig.ALERTS_REFRESH_INTERVAL);

        console.log('✅ Refresh intervals set up successfully');
    },

    // Load system statistics
    loadStats: async function () {
        try {
            console.log('📊 API: Loading stats...');
            const stats = await window.API.getStats();
            this.updateStatsUI(stats);
            console.log('✅ Stats updated:', stats);
            window.Helpers.debug('Stats updated', stats);
        } catch (error) {
            console.error('❌ Failed to load stats:', error);
            window.Helpers.logError('Failed to load stats', error);
        }
    },

    // Update statistics UI
    updateStatsUI: function (stats) {
        console.log('🎨 Updating stats UI with:', stats);

        const elements = {
            'total-scanned': stats.total_scanned || 0,
            'rogue-detected': stats.rogue_detected || 0,
            'legitimate-aps': stats.legitimate_aps || 0,
            'rogue-rate': `${stats.rogue_rate || 0}%`
        };

        Object.entries(elements).forEach(([id, value]) => {
            const element = document.getElementById(id);
            if (element) {
                element.textContent = value;
                console.log(`  ✓ Updated #${id} = ${value}`);
            } else {
                console.warn(`  ⚠️ Element #${id} not found`);
            }
        });
    },

    // Load recent alerts
    loadAlerts: async function () {
        try {
            // ✅ USE URL HASH - Most reliable check
            const currentHash = window.location.hash;

            if (currentHash === '#notifications') {
                console.log('📊 ✋ BLOCKED: Skipping Dashboard alert update - on notifications page');
                return;
            }

            console.log('📊 API: Loading alerts for Dashboard...');
            const data = await window.API.getAlerts(window.AppConfig.MAX_ALERTS_DISPLAY);
            this.displayAlerts(data.alerts);
            console.log('✅ Dashboard alerts updated');
        } catch (error) {
            console.error('❌ Failed to load alerts:', error);
        }
    },

    // Display alerts in UI
    displayAlerts: function (alerts) {
        const container = document.getElementById('alerts-container');
        if (!container) return;

        if (!alerts || alerts.length === 0) {
            container.innerHTML = `
                <div style="text-align: center; color: #00ff88; font-family: 'Consolas', monospace; padding: 20px;">
                    [SYSTEM STATUS] All systems operational - No active threats detected
                </div>
            `;
            return;
        }

        container.innerHTML = alerts.map(alert => `
            <div class="alert-item alert-severity-${alert.severity}">
                <div class="alert-time">[${window.Helpers.formatDateTime(alert.timestamp)}]</div>
                <div class="alert-message">${alert.message}</div>
                <div class="alert-details">
                    Network: ${alert.ssid || 'Unknown'} | 
                    Signal: ${alert.rssi || 'N/A'} dBm | 
                    Source: ${(alert.source || 'system').toUpperCase()}
                </div>
            </div>
        `).join('');
    },

    // Load performance metrics
    loadPerformanceMetrics: async function () {
        try {
            console.log('🔍 Loading ML performance metrics...');
            const data = await window.API.getPerformanceMetrics();
            console.log('📊 Performance data received:', data);

            const rfModels = window.Helpers.safeGet(data, 'latest_training.models.random_forest', {});
            console.log('🤖 RF Models data:', rfModels);

            const formatMetric = (value) => {
                if (!value || value === 0) return '0.00';
                return Math.floor((value || 0) * 100) / 100;
            };

            const updates = {
                'rf-recall': formatMetric(rfModels.recall),
                'rf-accuracy': formatMetric(rfModels.accuracy),
                'rf-f1_score': formatMetric(rfModels.f1_score),
                'rf-precision': formatMetric(rfModels.precision)
            };

            console.log('📝 ML metrics updates to apply:', updates);

            Object.entries(updates).forEach(([id, value]) => {
                const element = document.getElementById(id);
                console.log(`🎯 Updating ML metric element ${id}:`, element, 'with value:', value);
                if (element) {
                    element.textContent = value;
                    // Add visual feedback that update succeeded
                    element.style.transition = 'color 0.3s ease';
                    element.style.color = '#00ff88';
                    setTimeout(() => {
                        element.style.color = '';
                    }, 1000);
                } else {
                    console.error(`❌ ML metric element with ID '${id}' not found`);
                }
            });

            window.Helpers.debug('ML Performance metrics updated successfully', data);
        } catch (error) {
            console.error('❌ ML Performance metrics error:', error);
            window.Helpers.logError('Failed to load ML performance metrics', error);

            const defaultUpdates = {
                'rf-recall': '0.00',
                'rf-accuracy': '0.00',
                'rf-f1_score': '0.00',
                'rf-precision': '0.00'
            };

            Object.entries(defaultUpdates).forEach(([id, value]) => {
                const element = document.getElementById(id);
                if (element) {
                    element.textContent = value;
                }
            });

            window.Helpers.showNotification('ML performance metrics temporarily unavailable', 'warning', 3000);
        }
    },

    // Load chart data
    loadChartData: async function () {
        try {
            console.log('📊 Dashboard: Loading chart data...');

            // First ensure Chart.js is available
            if (typeof Chart === 'undefined') {
                console.error('❌ Chart.js library not loaded');
                setTimeout(() => this.loadChartData(), 2000); // Retry after 2 seconds
                return;
            }

            // Ensure Charts component is initialized
            if (!window.Charts) {
                console.error('❌ Charts component not available');
                return;
            }

            // Initialize charts if not already done
            if (!window.Charts.trendChart) {
                console.log('📊 Charts component not initialized, initializing now...');
                window.Charts.init();

                // Wait a bit for initialization
                await new Promise(resolve => setTimeout(resolve, 1000));
            }

            // Fetch chart data from API
            console.log('📊 Fetching chart data from API...');
            const data = await window.API.getChartData();
            console.log('📈 Chart API response:', data);

            // Validate data structure
            if (!data || data.error) {
                console.warn('⚠️ Invalid chart data received:', data?.error || 'No data');
                this.handleChartDataFallback();
                return;
            }

            // Check if charts component is ready to receive data
            if (!window.Charts.trendChart) {
                console.error('❌ Chart component still not ready after initialization');
                this.handleChartDataFallback();
                return;
            }

            // Update chart with received data
            console.log('📊 Updating chart with API data...');
            window.Charts.updateTrendChart(data);

            // Verify the chart was updated successfully
            setTimeout(() => {
                if (window.Charts.trendChart &&
                    window.Charts.trendChart.data.labels.length === 0) {
                    console.warn('⚠️ Chart appears empty after update, applying sample data');
                    window.Charts.createSampleChartData();
                }
            }, 500);

            window.Helpers.debug('Chart data loaded successfully', data);

        } catch (error) {
            console.error('❌ Chart data loading failed:', error);
            window.Helpers.logError('Failed to load chart data', error);
        }
    },

    // ADD this new method to handle chart data fallbacks:
    handleChartDataFallback: function () {
        console.log('📊 Applying chart data fallback...');

        // Try to create sample data if charts are available
        if (window.Charts && typeof window.Charts.createSampleChartData === 'function') {
            console.log('📊 Using Charts component sample data');
            window.Charts.createSampleChartData();
        } else {
            console.log('📊 Creating manual sample data');
        }
    },

    // ADD this method for manual chart creation as last resort:
    createManualChartFallback: function () {
        const canvas = document.getElementById('trend-chart');
        if (!canvas || typeof Chart === 'undefined') {
            console.error('❌ Cannot create manual chart fallback');
            return;
        }

        try {
            const ctx = canvas.getContext('2d');

            // Generate time labels
            const currentHour = new Date().getHours();
            const labels = Array.from({ length: 12 }, (_, i) => {
                const hour = (currentHour - 11 + i + 24) % 24;
                return `${hour.toString().padStart(2, '0')}:00`;
            });

            // Generate sample data
            const safeNetworks = labels.map(() => Math.floor(Math.random() * 10) + 5);
            const threatNetworks = labels.map(() => Math.floor(Math.random() * 3));

            const chart = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: labels,
                    datasets: [
                        {
                            label: 'Safe Network Packets',
                            data: safeNetworks,
                            borderColor: '#00ff88',
                            backgroundColor: 'rgba(0, 255, 136, 0.1)',
                            fill: true,
                            tension: 0.4,
                            borderWidth: 2
                        },
                        {
                            label: 'Threat Network Packets',
                            data: threatNetworks,
                            borderColor: '#e74c3c',
                            backgroundColor: 'rgba(231, 76, 60, 0.1)',
                            fill: true,
                            tension: 0.4,
                            borderWidth: 2
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            position: 'top',
                            labels: { color: '#ecf0f1' }
                        }
                    },
                    scales: {
                        x: {
                            ticks: { color: '#bdc3c7' },
                            grid: { color: 'rgba(0, 255, 136, 0.1)' },
                            title: {
                                display: true,
                                text: 'Time (Hours)',
                                color: '#00ff88'
                            }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: { color: '#bdc3c7' },
                            grid: { color: 'rgba(0, 255, 136, 0.1)' },
                            title: {
                                display: true,
                                text: 'Network Count',
                                color: '#00ff88'
                            }
                        }
                    }
                }
            });

            // Store reference in Charts component if available
            if (window.Charts) {
                window.Charts.trendChart = chart;
            }

            console.log('✅ Manual chart fallback created successfully');

        } catch (error) {
            console.error('❌ Failed to create manual chart fallback:', error);
        }
    },
    // force refresh
    forceComponentRefresh: function () {
        console.log('🔄 Forcing component refresh...');

        // Refresh ML performance metrics
        this.loadPerformanceMetrics();

        // Force chart refresh
        if (window.Charts && window.Charts.forceChartRefresh) {
            window.Charts.forceChartRefresh();
        }

        // Refresh other components
        this.loadStats();
        this.loadChartData();

        console.log('✅ Component refresh completed');
    },

    // Setup file upload functionality
    setupFileUpload: function () {
        const uploadArea = document.getElementById('upload-area');
        const fileInput = document.getElementById('file-input');

        if (!uploadArea || !fileInput) return;

        // ✅ CRITICAL: Remove any existing listeners first
        const newUploadArea = uploadArea.cloneNode(true);
        uploadArea.parentNode.replaceChild(newUploadArea, uploadArea);

        const newFileInput = fileInput.cloneNode(true);
        fileInput.parentNode.replaceChild(newFileInput, fileInput);

        // Use the new elements
        const cleanUploadArea = document.getElementById('upload-area');
        const cleanFileInput = document.getElementById('file-input');

        // Drag and drop handlers
        cleanUploadArea.addEventListener('dragover', (e) => {
            e.preventDefault();
            cleanUploadArea.classList.add('dragover');
        });

        cleanUploadArea.addEventListener('dragleave', () => {
            cleanUploadArea.classList.remove('dragover');
        });

        cleanUploadArea.addEventListener('drop', (e) => {
            e.preventDefault();
            cleanUploadArea.classList.remove('dragover');

            const files = e.dataTransfer.files;
            if (files.length > 0) {
                this.handleFileUpload(files[0]);
            }
        });

        // ✅ FIXED: Click handler only triggers file input
        cleanUploadArea.addEventListener('click', () => {
            cleanFileInput.click();
        });

        // ✅ FIXED: Only file input change triggers upload
        cleanFileInput.addEventListener('change', (e) => {
            if (e.target.files.length > 0) {
                this.handleFileUpload(e.target.files[0]);
            }
        });

        console.log('✅ File upload handlers setup (deduplicated)');
    },

    // Handle file upload - simplified validation for AWID-2
    handleFileUpload: async function (file) {
        // ✅ CRITICAL: Prevent duplicate uploads
        if (this.isUploading) {
            console.warn('🚫 Upload already in progress, ignoring duplicate call');
            return;
        }

        // ✅ Check if this is the exact same file being uploaded again
        if (this.currentUploadFile &&
            this.currentUploadFile.name === file.name &&
            this.currentUploadFile.size === file.size &&
            this.currentUploadFile.lastModified === file.lastModified) {
            console.warn('🚫 Same file already being uploaded, ignoring duplicate');
            return;
        }

        // ✅ Mark as uploading
        this.isUploading = true;
        this.currentUploadFile = file;

        const resultsDiv = document.getElementById('upload-results');
        const progressDiv = document.getElementById('upload-progress');
        const progressFill = document.getElementById('progress-fill');
        const progressText = document.getElementById('progress-text');
        const fileInput = document.getElementById('file-input');

        console.log('🔒 UPLOAD LOCKED - Starting file upload:', file.name);
        console.log('   File details:', {
            name: file.name,
            size: file.size,
            type: file.type,
            lastModified: new Date(file.lastModified).toISOString()
        });

        try {
            // Clear previous state
            this.clearPreviousUploadState();

            // File validation
            const allowedTypes = ['text/csv', 'application/json', 'application/vnd.ms-excel',
                'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'];
            const maxSize = 100 * 1024 * 1024;

            if (!allowedTypes.includes(file.type) &&
                !file.name.toLowerCase().match(/\.(csv|json|xlsx|xls)$/)) {
                throw new Error('Unsupported file format. Please upload CSV, JSON, or Excel files.');
            }

            if (file.size > maxSize) {
                throw new Error('File too large. Maximum size is 100MB.');
            }

            // Show progress
            window.Helpers.showElement(progressDiv);
            progressFill.style.width = '10%';
            progressText.textContent = 'Uploading...';

            const progressInterval = this.simulateUploadProgress(progressFill, progressText);

            // ✅ Create FormData ONCE
            const formData = new FormData();
            formData.append('file', file);

            console.log('📤 Calling API.uploadDataset (ONCE)...');

            // ✅ Single API call
            const result = await window.API.uploadDataset(formData);

            clearInterval(progressInterval);
            progressFill.style.width = '100%';
            progressText.textContent = 'Processing complete!';

            console.log('✅ Upload complete:', result);

            if (result.success) {
                // Update pagination state
                this.paginationState.batchId = result.batch_id;
                this.paginationState.currentPage = 1;
                this.paginationState.totalPages = result.pagination.total_pages;
                this.paginationState.filename = result.filename;

                localStorage.setItem('uploadPaginationState', JSON.stringify(this.paginationState));

                console.log('📦 Pagination state after setting:', this.paginationState);

                localStorage.setItem('currentBatchId', result.batch_id);
                localStorage.setItem('currentFilename', result.filename);

                // ✅ Display results (ONCE)
                this.displayAggregatedResults(result);

                // Refresh stats and charts
                this.loadStats();
                this.loadChartData();

                // Clear file input
                if (fileInput) fileInput.value = '';

                console.log('✅ Upload processing complete');

            } else {
                throw new Error(result.error || 'Upload failed');
            }

        } catch (error) {
            console.error('❌ Upload failed:', error);
            this.showUploadError(error.message);
            if (fileInput) fileInput.value = '';
        } finally {
            // ✅ CRITICAL: Always release the lock
            console.log('🔓 UPLOAD UNLOCKED');
            this.isUploading = false;
            this.currentUploadFile = null;

            // Hide progress after delay
            setTimeout(() => {
                window.Helpers.hideElement(progressDiv);
                progressFill.style.width = '0%';
            }, 2000);
        }
    },

    // ADD this new method to clear previous upload state:
    clearPreviousUploadState: function () {
        console.log('Clearing previous upload state...');

        this.paginationState = {
            currentBatchId: null,
            currentPage: 1,
            totalPages: 0,
            totalResults: 0,
            filename: null
        };

        localStorage.removeItem('currentBatchId');
        localStorage.removeItem('currentFilename');

        const resultsDiv = document.getElementById('upload-results');
        if (resultsDiv) {
            resultsDiv.innerHTML = '';
        }
    },

    // ALSO ADD this method to restore pagination state from localStorage:
    restorePaginationState: async function () {
        console.log('🔄 Attempting to restore pagination state...');

        if (this.paginationState.batchId && this.paginationState.batchId !== 'null') {
            console.log('✅ Using existing pagination state from memory:', this.paginationState);

            try {
                const response = await window.API.getDatasetResults(
                    this.paginationState.batchId,
                    1
                );

                if (response && response.aggregated_results) {
                    this.displayAggregatedResults(response);
                    return true;
                }
            } catch (error) {
                console.error('Failed to restore aggregated results:', error);
            }
        }

        const stored = localStorage.getItem('uploadPaginationState');
        if (stored) {
            try {
                const parsedState = JSON.parse(stored);
                if (parsedState.batchId && parsedState.batchId !== 'null') {
                    this.paginationState = parsedState;
                    console.log('✅ Restored pagination state from localStorage:', this.paginationState);

                    const response = await window.API.getDatasetResults(
                        parsedState.batchId,
                        1
                    );

                    if (response && response.aggregated_results) {
                        this.displayAggregatedResults(response);
                        return true;
                    }
                }
            } catch (error) {
                console.warn('Failed to parse stored pagination state:', error);
            }
        }

        console.log('ℹ️ No valid pagination state found');
        return false;
    },

    // NEW: Display restored results
    displayRestoredResults: function (data) {
        // Update pagination state
        this.paginationState = {
            uploadId: data.upload_id || null,
            batchId: data.batch_id || null,
            currentPage: data.pagination.page,
            totalPages: data.pagination.total_pages,
            totalResults: data.pagination.total_results,
            filename: data.filename,
            hasActiveResults: true
        };

        // Display the results
        this.displayUploadResults(data);

        // Show restoration notification
        window.Helpers.showNotification(
            `Session restored: ${data.filename || 'Dataset results'}`,
            'success',
            4000
        );
    },

    // ADD this new method to verify session exists on server:
    verifyAndRestoreSession: async function (state) {
        try {
            console.log('🔍 Verifying session exists on server:', state.currentUploadId);

            // Try to fetch the first page to verify session exists
            const response = await window.API.getDatasetResults(state.currentUploadId, 1);

            if (response.results) {
                // Session is valid, restore it
                this.paginationState = state;
                console.log('✅ Session verified and restored successfully');
                return true;
            } else {
                throw new Error('Session verification failed');
            }

        } catch (error) {
            console.warn('⚠️ Stored session invalid on server:', error.message);

            // Try to find valid session from server
            await this.findValidSessionFromServer();
            return false;
        }
    },
    // Aggregated results view
    displayAggregatedResults: function (data) {
        const resultsDiv = document.getElementById('upload-results');
        if (!resultsDiv) return;

        const { summary, aggregated_results, pagination, batch_id, filename } = data;

        console.log('Displaying aggregated results:', aggregated_results);

        let resultsHTML = '';

        // Add summary
        if (summary) {
            resultsHTML += `
                <div class="upload-summary">
                    <h4>[AWID-2 ANALYSIS COMPLETE] Dataset: ${filename || 'Unknown'}</h4>
                    <div class="summary-grid">
                        <div class="summary-item">
                            <div class="summary-value">${summary.total_packets || 0}</div>
                            <div class="summary-label">Total Records</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${summary.attack_traffic || 0}</div>
                            <div class="summary-label">Threats Found</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${summary.attack_percentage || '0%'}</div>
                            <div class="summary-label">Threat Rate</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${Object.keys(aggregated_results || {}).length}</div>
                            <div class="summary-label">Types</div>
                        </div>
                    </div>
                </div>
            `;
        }

        // Display results grouped by detection type and BSSID
        if (aggregated_results && Object.keys(aggregated_results).length > 0) {
            resultsHTML += this.createAggregatedResultsView(aggregated_results);
        } else {
            resultsHTML += `
                <div style="text-align: center; color: #7f8c8d; padding: 40px; font-family: 'Consolas', monospace;">
                    No results to display
                </div>
            `;
        }

        resultsDiv.innerHTML = resultsHTML;

        // Setup collapsible sections
        this.setupCollapsibleSections();
    },

    createAggregatedResultsView: function (aggregated_results) {
        const attackTypeConfig = {
            'normal': { icon: '🟢', label: 'Normal Traffic', className: 'normal' },
            'injection': { icon: '🔴', label: 'Injection Attack', className: 'injection' },
            'impersonation': { icon: '🟡', label: 'Impersonation Attack', className: 'impersonation' },
            'flooding': { icon: '🟠', label: 'Flooding Attack', className: 'flooding' }
        };

        let html = '<div class="aggregated-results-container">';

        const sortedTypes = Object.keys(aggregated_results).sort((a, b) => {
            if (a === 'normal') return 1;
            if (b === 'normal') return -1;
            return a.localeCompare(b);
        });

        sortedTypes.forEach(attackType => {
            const bssidGroups = aggregated_results[attackType];
            const config = attackTypeConfig[attackType] || attackTypeConfig['normal'];
            const totalPackets = Object.values(bssidGroups).reduce((sum, group) => sum + group.count, 0);

            html += `
            <div class="attack-type-section">
                <div class="attack-type-header ${config.className}" onclick="window.Dashboard.toggleSection('${attackType}')">
                    <div class="attack-type-title ${config.className}">
                        ${config.icon} ${config.label}
                        <span id="toggle-icon-${attackType}" class="toggle-icon">▼</span>
                    </div>
                    <div class="attack-type-stats">
                        ${totalPackets} packets | ${Object.keys(bssidGroups).length} BSSIDs
                    </div>
                </div>
                
                <div id="section-${attackType}" class="attack-type-content">
        `;

            Object.keys(bssidGroups).forEach((bssid, index) => {
                const group = bssidGroups[bssid];
                html += this.createBSSIDGroup(bssid, group, config, attackType, index);
            });

            html += `
                </div>
            </div>
        `;
        });

        html += '</div>';
        return html;
    },

    createBSSIDGroup: function (bssid, group, config, attackType, index) {
        const bssidId = `${attackType}-${index}`;
        const bssidExplanation = group.explanation || null;

        return `
        <div class="bssid-group">
            <div class="bssid-header ${config.className}" onclick="window.Dashboard.toggleBSSID('${bssidId}')">
                <div class="bssid-title ${config.className}">
                    📡 BSSID: ${bssid}
                    <span id="toggle-icon-${bssidId}" class="toggle-icon">▼</span>
                </div>
                <div class="bssid-packet-count">
                    ${group.count} packet${group.count > 1 ? 's' : ''}
                </div>
            </div>
            
            <div id="bssid-${bssidId}" class="bssid-packets">
                ${bssidExplanation ? this.createBSSIDExplanationCard(bssidExplanation, config, attackType) : ''}
                ${group.packets.map(packet => this.createSimplifiedPacketCard(packet, config)).join('')}
            </div>
        </div>
    `;
    },

    createBSSIDExplanationCard: function (explanation, config, attackType) {
        return `
        <div class="bssid-explanation-card ${config.className}">
            <div class="explanation-title ${config.className}">
                BSSID Analysis Summary
            </div>
            
            <div class="explanation-summary">
                ${explanation.summary || 'Classification completed for this BSSID'}
            </div>
            
            ${explanation.confidence_factors ? `
                <div class="confidence-metrics">
                    <div class="confidence-metrics-title">
                        📈 Confidence Metrics:
                    </div>
                    <div class="confidence-metrics-grid">
                        <div class="confidence-metric-item">
                            <strong>Avg Confidence:</strong> 
                            ${(explanation.confidence_factors.avg_confidence * 100).toFixed(1)}%
                        </div>
                        <div class="confidence-metric-item">
                            <strong>Packet Count:</strong> 
                            ${explanation.confidence_factors.packet_count}
                        </div>
                        ${explanation.confidence_factors.min_confidence !== undefined ? `
                            <div class="confidence-metric-item">
                                <strong>Min Confidence:</strong> 
                                ${(explanation.confidence_factors.min_confidence * 100).toFixed(1)}%
                            </div>
                        ` : ''}
                        ${explanation.confidence_factors.max_confidence !== undefined ? `
                            <div class="confidence-metric-item">
                                <strong>Max Confidence:</strong> 
                                ${(explanation.confidence_factors.max_confidence * 100).toFixed(1)}%
                            </div>
                        ` : ''}
                    </div>
                </div>
            ` : ''}
            
            <div class="explanation-footer">
                <span>
                    Analysis Method: 
                    <strong class="explanation-method">
                        ${explanation.method === 'feature_aggregation' ? 'Feature Aggregation (SHAP)' :
                explanation.method === 'template_fallback' ? 'Template-based' :
                    explanation.method || 'ML Analysis'}
                    </strong>
                </span>
                <span>
                    Packets: ${explanation.confidence_factors?.packet_count || 'Multiple'}
                </span>
            </div>
        </div>
    `;
    },

    createSimplifiedPacketCard: function (packet, config) {
        const packetData = packet.packet_data || {};
        const confidence = Math.round((packet.confidence || 0) * 100);
        const riskLevel = packet.risk_level || 'unknown';
        const predictionLabel = packet.prediction_label || packet.prediction || 'Unknown';
        const isAttack = packet.is_attack || packet.prediction === 1;

        const classificationType = isAttack ? 'THREAT' : 'NORMAL';
        const classificationClass = isAttack ? 'threat' : 'normal';

        const confidenceClass = confidence > 80 ? 'high' : confidence > 60 ? 'medium' : 'low';
        const riskClass = riskLevel.toLowerCase();

        return `
        <div class="packet-card ${config.className}">
            <div class="packet-header">
                <strong class="packet-number ${config.className}">
                    📦 Packet #${packet.record_index || 'N/A'}
                </strong>
                <span class="packet-classification ${classificationClass}">
                    ${classificationType}
                </span>
            </div>
            
            <div class="packet-details-grid">
                <div>
                    <strong>Frame Length:</strong> 
                    <span>${packetData.frame_length || 'N/A'}</span>
                </div>
                <div>
                    <strong>Signal:</strong> 
                    <span>${packetData.signal_strength || 'N/A'} dBm</span>
                </div>
                <div>
                    <strong>Source MAC:</strong> 
                    <span>${this.formatMacAddress(packetData.source_mac)}</span>
                </div>
                <div>
                    <strong>Dest MAC:</strong> 
                    <span>${this.formatMacAddress(packetData.dest_mac)}</span>
                </div>
            </div>
            
            <div class="packet-classification-info">
                <div class="classification-metric">
                    <div class="classification-metric-label">TYPE</div>
                    <div class="classification-metric-value">${predictionLabel}</div>
                </div>
                <div class="classification-metric">
                    <div class="classification-metric-label">CONFIDENCE</div>
                    <div class="classification-metric-value ${confidenceClass}">${confidence}%</div>
                </div>
                <div class="classification-metric">
                    <div class="classification-metric-label">RISK LEVEL</div>
                    <div class="classification-metric-value ${riskClass}">${riskLevel.toUpperCase()}</div>
                </div>
            </div>
        </div>
    `;
    },

    toggleSection: function (attackType) {
        const section = document.getElementById(`section-${attackType}`);
        const icon = document.getElementById(`toggle-icon-${attackType}`);

        if (section.style.display === 'none') {
            section.style.display = 'block';
            icon.textContent = '▼';
        } else {
            section.style.display = 'none';
            icon.textContent = '▶';
        }
    },

    toggleBSSID: function (bssidId) {
        const section = document.getElementById(`bssid-${bssidId}`);
        const icon = document.getElementById(`toggle-icon-${bssidId}`);

        if (section.style.display === 'none') {
            section.style.display = 'block';
            icon.textContent = '▼';
        } else {
            section.style.display = 'none';
            icon.textContent = '▶';
        }
    },

    setupCollapsibleSections: function () {
        // This function is called after rendering to ensure all event handlers are ready
        console.log('Collapsible sections ready');
    },

    // ADD this method to find and restore a valid session from the server:
    findValidSessionFromServer: async function () {
        try {
            console.log('🔍 Searching for valid session from server...');

            // Make a request that will trigger the debug response
            const response = await fetch('/api/dataset-results/invalid-id-to-get-debug-info?page=1', {
                credentials: 'include'
            });

            const data = await response.json();
            console.log('Debug response:', data);

            // Check if we got debug info with available sessions
            if (data.debug_info && data.debug_info.available_sessions &&
                data.debug_info.available_sessions.length > 0) {

                console.log('✅ Found available sessions:', data.debug_info.available_sessions);

                // Try each available session until we find one that works
                const availableSessions = data.debug_info.available_sessions;

                for (let sessionKey of availableSessions) {
                    console.log('🔍 Testing session:', sessionKey);

                    // Extract upload ID from session key
                    const uploadId = sessionKey.replace('upload_results_', '');

                    try {
                        // Test this session by requesting page 1
                        const testResponse = await window.API.getDatasetResults(uploadId, 1);

                        if (testResponse && testResponse.results) {
                            console.log('✅ Found working session:', uploadId);

                            // This session works, restore it
                            this.paginationState = {
                                currentUploadId: uploadId,
                                currentPage: 1,
                                totalPages: testResponse.pagination?.total_pages || 0,
                                totalResults: testResponse.pagination?.total_results || 0,
                                filename: testResponse.filename || 'Recovered Session',
                                timestamp: Date.now()
                            };

                            // Save to localStorage
                            localStorage.setItem('uploadPaginationState', JSON.stringify(this.paginationState));

                            // Display the results immediately
                            this.displayUploadResults({
                                filename: testResponse.filename,
                                summary: testResponse.summary,
                                results: testResponse.results,
                                pagination: testResponse.pagination,
                                upload_id: uploadId
                            });

                            window.Helpers.showNotification(
                                `Session recovered: ${testResponse.filename || 'Dataset'}`,
                                'success',
                                4000
                            );

                            return true;
                        }
                    } catch (error) {
                        console.log(`❌ Session ${uploadId} failed:`, error.message);
                        // Continue to next session
                        continue;
                    }
                }

                console.log('❌ No working sessions found among available sessions');
            } else {
                console.log('❌ No available sessions found in server response');
            }

        } catch (error) {
            console.error('❌ Error searching for valid sessions:', error);
        }

        // No valid sessions found, clean up
        this.clearPreviousUploadState();
        return false;
    },

    // ADD this simpler recovery method as a backup:
    recoverLatestSession: async function () {
        console.log('🔄 Attempting to recover latest session...');

        try {
            // Try to get debug info by making a request with a fake ID
            const response = await fetch('/api/dataset-results/debug-request?page=1', {
                credentials: 'include'
            });

            const data = await response.json();

            if (data.debug_info && data.debug_info.available_sessions) {
                const sessions = data.debug_info.available_sessions;
                console.log('Available sessions found:', sessions);

                // Take the last session (most recent)
                if (sessions.length > 0) {
                    const latestSessionKey = sessions[sessions.length - 1];
                    const uploadId = latestSessionKey.replace('upload_results_', '');

                    console.log('Attempting to recover session:', uploadId);

                    // Try to load page 1 of this session
                    const testResponse = await window.API.getDatasetResults(uploadId, 1);

                    if (testResponse && testResponse.results) {
                        // Success! Update state and display
                        this.paginationState = {
                            currentUploadId: uploadId,
                            currentPage: 1,
                            totalPages: testResponse.pagination?.total_pages || 0,
                            totalResults: testResponse.pagination?.total_results || 0,
                            filename: testResponse.filename || 'Recovered Session',
                            timestamp: Date.now()
                        };

                        localStorage.setItem('uploadPaginationState', JSON.stringify(this.paginationState));

                        this.displayUploadResults({
                            filename: testResponse.filename,
                            summary: testResponse.summary,
                            results: testResponse.results,
                            pagination: testResponse.pagination,
                            upload_id: uploadId
                        });

                        window.Helpers.showNotification('Session recovered successfully!', 'success');
                        return true;
                    }
                }
            }

            throw new Error('No valid sessions available');

        } catch (error) {
            console.error('Session recovery failed:', error);
            window.Helpers.showNotification('Could not recover session. Please upload a new dataset.', 'warning');
            this.clearPreviousUploadState();
            return false;
        }
    },

    // Simulate upload progress
    simulateUploadProgress: function (progressFill, progressText) {
        let progress = 10;
        return setInterval(() => {
            progress += Math.random() * 20;
            if (progress > 90) progress = 90;
            progressFill.style.width = progress + '%';

            if (progress < 30) progressText.textContent = 'Uploading...';
            else if (progress < 60) progressText.textContent = 'Preprocessing AWID-2 data...';
            else if (progress < 90) progressText.textContent = 'Running ML analysis...';
        }, 500);
    },

    // Show upload error
    showUploadError: function (errorMessage) {
        const resultsDiv = document.getElementById('upload-results');
        if (!resultsDiv) return;

        resultsDiv.innerHTML = `
            <div style="background: rgba(231, 76, 60, 0.1); border: 1px solid #e74c3c; border-radius: 8px; padding: 20px; color: #e74c3c; font-family: 'Consolas', monospace;">
                <strong>[UPLOAD FAILED]</strong><br>
                ${errorMessage}<br><br>
                <strong>Requirements:</strong><br>
                • Supported formats: CSV, JSON, XLSX, XLS<br>
                • Maximum file size: 100 MB<br>
                • Any dataset structure accepted - AWID-2 preprocessing will handle it
            </div>
        `;

        window.Helpers.showNotification('Upload failed: ' + errorMessage, 'error');
    },

    displayUploadResults: function (data) {
        const resultsDiv = document.getElementById('upload-results');
        if (!resultsDiv) return;

        const { summary, results, pagination, batch_id, filename } = data;

        console.log('displayUploadResults called with:', {
            hasSummary: !!summary,
            resultsCount: results ? results.length : 0,
            hasExplanations: results && results[0] ? !!results[0].explanation : false,
            firstResult: results && results[0] ? results[0] : null,
            hasPagination: !!pagination,
            batchId: batch_id,
            filename: filename,
            paginationDetails: pagination
        });

        // Update pagination state if data is available
        if (batch_id && pagination) {
            console.log('Updating pagination state from displayUploadResults');
            this.paginationState.batchId = batch_id;
            this.paginationState.currentPage = pagination.page;
            this.paginationState.totalPages = pagination.total_pages;
            this.paginationState.totalResults = pagination.total_results;
            this.paginationState.filename = filename || data.filename;
        }

        // Build the results display
        let resultsHTML = '';

        // Add summary if available
        if (summary) {
            resultsHTML += `
                <div class="upload-summary">
                    <h4>[AWID-2 ANALYSIS COMPLETE] Dataset: ${filename || 'Unknown'}</h4>
                    <div class="summary-grid">
                        <div class="summary-item">
                            <div class="summary-value">${summary.total_packets || summary.total_records || 0}</div>
                            <div class="summary-label">Total Records</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${summary.attack_traffic || 0}</div>
                            <div class="summary-label">Threats Found</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${summary.attack_percentage || '0%'}</div>
                            <div class="summary-label">Threat Rate</div>
                        </div>
                        <div class="summary-item">
                            <div class="summary-value">${pagination ? pagination.total_pages : 1}</div>
                            <div class="summary-label">Total Pages</div>
                        </div>
                    </div>
                </div>
            `;
        }

        // ALWAYS add pagination controls if pagination exists and has more than 1 page
        if (pagination && pagination.total_pages > 1) {
            console.log('Adding pagination controls - total pages:', pagination.total_pages);
            resultsHTML += this.createPaginationControls(pagination);
        } else {
            console.log('No pagination controls added:', {
                hasPagination: !!pagination,
                totalPages: pagination ? pagination.total_pages : 'N/A'
            });
        }

        // Add results container
        resultsHTML += `
            <div class="results-container" style="border: 1px solid rgba(0, 255, 136, 0.3); border-radius: 8px; margin-top: 15px;">
                <div class="results-header" style="padding: 10px 15px; background: rgba(0, 255, 136, 0.1); border-bottom: 1px solid rgba(0, 255, 136, 0.3); font-family: 'Consolas', monospace; font-size: 0.9rem;">
                    ${pagination ?
                `Showing ${pagination.start_index}-${pagination.end_index} of ${pagination.total_results} records (Page ${pagination.page} of ${pagination.total_pages})` :
                `Showing ${results ? results.length : 0} records`
            }
                </div>
                <div class="results-content" style="max-height: 700px; overflow-y: auto;">
                    ${results ? results.map(result => this.createUploadResultCard(result)).join('') : '<div style="padding: 20px; text-align: center; color: #7f8c8d;">No results to display</div>'}
                </div>
            </div>
        `;

        // Add bottom pagination controls if more than 1 page
        if (pagination && pagination.total_pages > 1) {
            resultsHTML += this.createPaginationControls(pagination);
        }

        resultsDiv.innerHTML = resultsHTML;

        // Setup pagination event listeners if pagination exists
        if (pagination && pagination.total_pages > 1) {
            console.log('Setting up pagination event listeners...');
            this.setupPaginationEventListeners();
        }
    },

    // Create pagination controls
    createPaginationControls: function (pagination) {
        const { page, total_pages, has_prev, has_next } = pagination;

        const generatePageNumbers = () => {
            const pages = [];
            const start = Math.max(1, page - 2);
            const end = Math.min(total_pages, page + 2);

            if (start > 1) {
                pages.push(1);
                if (start > 2) pages.push('...');
            }

            for (let i = start; i <= end; i++) {
                pages.push(i);
            }

            if (end < total_pages) {
                if (end < total_pages - 1) pages.push('...');
                pages.push(total_pages);
            }

            return pages;
        };

        const pageNumbers = generatePageNumbers();

        return `
        <div class="pagination-controls">
            <button class="pagination-btn" data-action="first" ${!has_prev ? 'disabled' : ''}>
                First
            </button>
            
            <button class="pagination-btn" data-action="prev" ${!has_prev ? 'disabled' : ''}>
                Previous
            </button>
            
            <div class="page-numbers">
                ${pageNumbers.map(pageNum =>
            pageNum === '...' ?
                `<span class="page-ellipsis">...</span>` :
                `<button class="pagination-btn page-number" data-page="${pageNum}" 
                                ${pageNum === page ? 'data-current="true"' : ''}>
                            ${pageNum}
                        </button>`
        ).join('')}
            </div>
            
            <button class="pagination-btn" data-action="next" ${!has_next ? 'disabled' : ''}>
                Next
            </button>
            
            <button class="pagination-btn" data-action="last" ${!has_next ? 'disabled' : ''}>
                Last
            </button>
            
            <div class="pagination-info">
                Page ${page} of ${total_pages} (${pagination.total_results} total results)
            </div>
        </div>
    `;
    },

    setupPaginationEventListeners: function () {
        console.log('🔧 [PAGINATION] Setting up event listeners...');
        console.log('🔍 [PAGINATION] Current state:', this.paginationState);

        const paginationBtns = document.querySelectorAll('.pagination-btn');

        paginationBtns.forEach(btn => {
            btn.addEventListener('click', async (e) => {
                e.preventDefault();

                if (btn.disabled) {
                    return;
                }

                const action = btn.dataset.action;
                const pageNum = btn.dataset.page;

                // ✅ FIXED: Validate state before navigation
                if (!this.paginationState.batchId) {
                    console.error('❌ [PAGINATION] No batch_id in state!');
                    window.Helpers.showNotification('Session lost. Please re-upload dataset.', 'error');
                    return;
                }

                let targetPage = this.paginationState.currentPage;

                // Determine target page
                switch (action) {
                    case 'first':
                        targetPage = 1;
                        break;
                    case 'prev':
                        targetPage = Math.max(1, this.paginationState.currentPage - 1);
                        break;
                    case 'next':
                        targetPage = Math.min(this.paginationState.totalPages, this.paginationState.currentPage + 1);
                        break;
                    case 'last':
                        targetPage = this.paginationState.totalPages;
                        break;
                    default:
                        if (pageNum) {
                            targetPage = parseInt(pageNum);
                        }
                }

                console.log(`🔄 [PAGINATION] Navigating: ${this.paginationState.currentPage} → ${targetPage}`);
                console.log(`🔄 [PAGINATION] Using batch_id: ${this.paginationState.batchId}`);

                await this.loadDatasetPage(targetPage);
            });
        });

        console.log('✅ [PAGINATION] Event listeners attached');
    },
    recoverPagination: async function () {
        console.log('🚑 Emergency pagination recovery...');

        try {
            // Clear broken state
            this.initializePaginationState();

            // Try to restore from available data
            const restored = await this.restorePaginationState();

            if (restored) {
                window.Helpers.showNotification('Pagination recovered!', 'success');
                return true;
            } else {
                window.Helpers.showNotification('No data available for recovery', 'warning');
                return false;
            }

        } catch (error) {
            console.error('❌ Recovery failed:', error);
            window.Helpers.showNotification('Recovery failed', 'error');
            return false;
        }
    },

    // Load specific page of dataset results
    loadDatasetPage: async function (page) {
        console.log(`🔄 [PAGINATION] Loading page ${page}...`);
        console.log(`🔍 [PAGINATION] Current state:`, this.paginationState);

        if (!this.paginationState.batchId) {
            console.error('❌ [PAGINATION] No batch_id available!');
            window.Helpers.showNotification('No dataset loaded', 'error');
            return;
        }

        const batchId = this.paginationState.batchId;
        if (batchId === 'null' || batchId === 'undefined' || batchId === '') {
            console.error('❌ [PAGINATION] Invalid batch_id:', batchId);
            window.Helpers.showNotification('Invalid dataset reference', 'error');
            return;
        }

        try {
            // Show loading state
            const resultsContent = document.querySelector('.results-content');
            if (resultsContent) {
                resultsContent.innerHTML = `
                <div style="text-align: center; padding: 40px; color: #00ff88; font-family: 'Consolas', monospace;">
                    <div>⏳ Loading page ${page}...</div>
                    <div style="font-size: 0.9rem; color: #7f8c8d; margin-top: 10px;">
                        Batch ID: ${batchId}
                    </div>
                </div>
            `;
            }

            console.log(`📡 [PAGINATION] Fetching: batch_id=${batchId}, page=${page}`);

            const response = await window.API.getDatasetResults(batchId, page);

            console.log(`📦 [PAGINATION] API Response:`, response);

            if (!response || !response.results) {
                throw new Error('Invalid response from server');
            }

            if (response.batch_id !== batchId) {
                console.warn(`⚠️ [PAGINATION] Batch ID mismatch!`);
                console.warn(`   Expected: ${batchId}`);
                console.warn(`   Received: ${response.batch_id}`);
            }

            if (response.results.length > 0) {
                const first = response.results[0];
                console.log(`📊 [PAGINATION] First result:`, {
                    detection_id: first.detection_id,
                    has_packet_data: !!first.packet_data,
                    has_explanation: !!first.explanation,
                    is_attack: first.is_attack,
                    prediction_label: first.prediction_label
                });
            }

            // Update pagination state
            this.paginationState.currentPage = page;
            this.paginationState.totalPages = response.pagination.total_pages;

            this.displayPaginatedResults(response);

            // Scroll to top of results
            const resultsContainer = document.querySelector('.results-container');
            if (resultsContainer) {
                resultsContainer.scrollIntoView({ behavior: 'smooth' });
            }

            console.log(`✅ [PAGINATION] Page ${page} loaded successfully`);

        } catch (error) {
            console.error(`❌ [PAGINATION] Failed to load page ${page}:`, error);

            // Show error in results area
            const resultsContent = document.querySelector('.results-content');
            if (resultsContent) {
                resultsContent.innerHTML = `
                <div style="padding: 20px; text-align: center; color: #e74c3c;">
                    <strong>Failed to load page ${page}</strong><br>
                    ${error.message || 'Unknown error'}
                </div>
            `;
            }

            window.Helpers.showNotification(`Failed to load page ${page}`, 'error');
        }
    },

    displayPaginatedResults: function (response) {
        const resultsDiv = document.getElementById('upload-results');
        if (!resultsDiv) return;

        const { results, pagination, summary, filename, batch_id } = response;

        console.log('📊 [DISPLAY] Rendering paginated results:', {
            results_count: results ? results.length : 0,
            has_pagination: !!pagination,
            batch_id: batch_id
        });

        let resultsHTML = '';

        // Add summary if available (usually only on first page)
        if (summary) {
            resultsHTML += `
            <div class="upload-summary">
                <h4>[DATASET ANALYSIS] ${filename || 'Dataset Results'}</h4>
                <div class="summary-grid">
                    <div class="summary-item">
                        <div class="summary-value">${summary.total_records || pagination.total_results || 0}</div>
                        <div class="summary-label">Total Records</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">${summary.attack_traffic || 'N/A'}</div>
                        <div class="summary-label">Threats Found</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">${summary.attack_percentage || 'N/A'}</div>
                        <div class="summary-label">Threat Rate</div>
                    </div>
                    <div class="summary-item">
                        <div class="summary-value">${pagination.total_pages}</div>
                        <div class="summary-label">Total Pages</div>
                    </div>
                </div>
            </div>
        `;
        }

        // Add pagination controls (top)
        if (pagination.total_pages > 1) {
            resultsHTML += this.createPaginationControls(pagination);
        }

        resultsHTML += `
        <div class="results-container" style="border: 1px solid rgba(0, 255, 136, 0.3); border-radius: 8px; margin-top: 15px;">
            <div class="results-header" style="padding: 10px 15px; background: rgba(0, 255, 136, 0.1); border-bottom: 1px solid rgba(0, 255, 136, 0.3); font-family: 'Consolas', monospace; font-size: 0.9rem;">
                Showing ${pagination.start_index}-${pagination.end_index} of ${pagination.total_results} results (Page ${pagination.page} of ${pagination.total_pages})
            </div>
            <div class="results-content" style="max-height: 700px; overflow-y: auto;">
                ${results && results.length > 0 ?
                results.map(result => {
                    // ✅ CRITICAL: Use SAME function for ALL pages
                    return this.createUploadResultCard(result);
                }).join('') :
                '<div style="padding: 20px; text-align: center; color: #7f8c8d;">No results to display</div>'
            }
            </div>
        </div>
    `;

        // Add bottom pagination controls
        if (pagination.total_pages > 1) {
            resultsHTML += this.createPaginationControls(pagination);
        }

        resultsDiv.innerHTML = resultsHTML;

        // Setup pagination event listeners
        if (pagination.total_pages > 1) {
            this.setupPaginationEventListeners();
        }

        console.log('✅ [DISPLAY] Paginated results rendered');
    },

    // createResultCard: function (result, source = 'session') {
    //     if (source === 'database' || result.detection_id) {
    //         return this.createDatabaseResultCard(result);
    //     } else {
    //         return this.createUploadResultCard(result);
    //     }
    // },

    displayUploadResults: function (data) {
        const resultsDiv = document.getElementById('upload-results');
        if (!resultsDiv) return;

        // Update pagination state with upload data
        if (data.upload_id || data.batch_id) {
            this.paginationState = {
                uploadId: data.upload_id || null,
                batchId: data.batch_id || null,
                currentPage: data.pagination ? data.pagination.page : 1,
                totalPages: data.pagination ? data.pagination.total_pages : 1,
                totalResults: data.pagination ? data.pagination.total_results : data.results ? data.results.length : 0,
                filename: data.filename,
                hasActiveResults: true
            };

            console.log('📄 Updated pagination state after upload:', this.paginationState);
        }

        // Display the results
        this.displayPaginatedResults(data);
    },

    // Add method to create database result cards
    createUploadResultCard: function (result) {
        // ✅ SIMPLEST FIX: Just trust the is_attack flag
        const isRogue = result.is_attack === true;

        const statusColor = isRogue ? '#e74c3c' : '#00ff88';
        const statusText = isRogue ? '[THREAT]' : '[SAFE]';
        const confidence = Math.round((result.confidence || 0) * 100);

        // Get prediction label
        const predictionLabel = result.prediction_label ||
            (isRogue ? 'Threat Detected' : 'Normal Traffic');

        // Build explanation HTML if available
        let explanationHTML = '';

        if (result.explanation) {
            const exp = result.explanation;

            explanationHTML = `
            <div style="margin-top: 15px; padding: 12px; background: rgba(0, 0, 0, 0.3); border-radius: 6px; border-left: 3px solid ${statusColor};">
                <div style="font-weight: bold; color: ${statusColor}; margin-bottom: 8px;">
                    🔍 Why was this classified as ${isRogue ? 'THREAT' : 'SAFE'}?
                </div>
                <div style="font-size: 0.9rem; color: #bdc3c7; line-height: 1.5; margin-bottom: 10px;">
                    ${exp.summary || 'Classification based on packet analysis'}
                </div>
                
                ${exp.top_features && exp.top_features.length > 0 ? `
                    <div style="margin-top: 10px;">
                        <div style="font-size: 0.85rem; color: #00ff88; margin-bottom: 5px; font-weight: bold;">📊 Key Factors:</div>
                        <ul style="margin: 5px 0; padding-left: 20px; font-size: 0.85rem; color: #bdc3c7;">
                            ${exp.top_features.slice(0, 3).map(f => `
                                <li style="margin-bottom: 5px;">
                                    <strong style="color: #ecf0f1;">${f.readable_name}</strong>: ${f.explanation}
                                </li>
                            `).join('')}
                        </ul>
                    </div>
                ` : ''}
                
                <div style="margin-top: 10px; padding-top: 8px; border-top: 1px solid rgba(127, 140, 141, 0.3); font-size: 0.75rem; color: #7f8c8d;">
                    Explanation Method: ${exp.method || 'ML Analysis'}
                </div>
            </div>
        `;
        } else {
            // Simplified explanation for database-only results
            explanationHTML = `
            <div style="margin-top: 10px; padding: 8px; background: rgba(0, 0, 0, 0.2); border-radius: 4px; font-size: 0.85rem; color: #7f8c8d; text-align: center;">
                💡 Classification based on Random Forest ML model (Confidence: ${confidence}%)
            </div>
        `;
        }

        // Build packet data section
        let packetDataHTML = '';

        if (result.packet_data) {
            // Full packet data available
            packetDataHTML = `
            <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; font-size: 0.9rem; color: #bdc3c7;">
                <div>
                    <strong>Packet Parameters:</strong><br>
                    Frame Length: ${result.packet_data.frame_length || 'N/A'}<br>
                    Signal: ${result.packet_data.signal_strength || 'N/A'} dBm<br>
                    Source MAC: ${this.formatMacAddress(result.packet_data.source_mac)}<br>
                    Dest MAC: ${this.formatMacAddress(result.packet_data.dest_mac)}
                </div>
                <div>
                    <strong>ML Analysis:</strong><br>
                    Confidence: ${confidence}%<br>
                    Risk Level: ${result.risk_level ? result.risk_level.toUpperCase() : (isRogue ? 'HIGH' : 'LOW')}<br>
                    Attack Type: ${result.prediction_class || predictionLabel}<br>
                    BSSID: ${this.formatMacAddress(result.packet_data.bssid)}
                </div>
            </div>
        `;
        } else {
            // Minimal data from database
            packetDataHTML = `
            <div style="font-size: 0.9rem; color: #bdc3c7;">
                <strong>Detection Details:</strong><br>
                Timestamp: ${result.timestamp || 'N/A'}<br>
                Confidence: ${confidence}%<br>
                Classification: ${predictionLabel}<br>
                ${result.alert_message ? `Alert: ${result.alert_message}<br>` : ''}
                ${result.severity ? `Severity: ${result.severity.toUpperCase()}` : ''}
            </div>
        `;
        }

        // Build the card
        return `
        <div style="background: rgba(0, 0, 0, 0.2); border-left: 4px solid ${statusColor}; padding: 15px; margin: 8px; border-radius: 0 8px 8px 0; font-family: 'Consolas', monospace;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
                <strong style="color: ${statusColor};">${statusText} ${predictionLabel}</strong>
                <span style="color: #7f8c8d; font-size: 0.9rem;">
                    ${result.record_index ? `Packet #${result.record_index}` :
                result.detection_id ? `Detection #${result.detection_id}` :
                    'Record'}
                </span>
            </div>
            
            ${packetDataHTML}
            
            ${explanationHTML}
            
            ${result.true_label ? `
            
            ` : ``}
        </div >
            `;
    },

    // ADD this helper method to restore upload session:
    restoreUploadSession: function () {
        console.log('🔄 Attempting to restore upload session...');
        const restored = this.restorePaginationState();
        if (restored) {
            // Try to load the first page
            this.loadDatasetPage(1);
            window.Helpers.showNotification('Session restored successfully', 'success');
        } else {
            window.Helpers.showNotification('Could not restore session. Please upload a new dataset.', 'error');
        }
    },

    // Format MAC address for display
    formatMacAddress: function (mac) {
        // Handle null, undefined, or invalid values
        if (!mac ||
            mac === 'N/A' ||
            mac === 'null' ||
            mac === null ||
            mac === 'Unknown BSSID' ||
            String(mac).toLowerCase() === 'nan') {
            return 'Unknown BSSID';
        }

        // If it's already a formatted MAC address, validate and uppercase
        if (typeof mac === 'string' && mac.includes(':')) {
            // Basic validation: should have 5 colons
            if ((mac.match(/:/g) || []).length === 5) {
                return mac.toUpperCase();
            } else {
                return 'Unknown BSSID';
            }
        }

        // If it's a numeric MAC, convert to format
        if (typeof mac === 'number' || (typeof mac === 'string' && !isNaN(mac) && !mac.includes(':'))) {
            try {
                // Convert to absolute value to handle negatives
                let num = Math.abs(parseInt(mac));

                // Handle out-of-range values (MAC is 48-bit max)
                if (num > 281474976710655) {
                    return 'Unknown BSSID';
                }

                const hexStr = num.toString(16).padStart(12, '0');
                // Take last 12 characters in case of overflow
                const truncated = hexStr.slice(-12);
                return truncated.match(/.{2}/g).join(':').toUpperCase();
            } catch (e) {
                return 'Unknown BSSID';
            }
        }

        // Fallback: try to uppercase if it's a string
        if (typeof mac === 'string' && mac.length < 50) {
            return mac.toUpperCase();
        }

        return 'Unknown BSSID';
    },

    // Create upload result card for AWID-2 packet data
    // createUploadResultCard: function (result) {
    //     const isRogue = result.is_attack;
    //     const statusColor = isRogue ? '#e74c3c' : '#00ff88';
    //     const statusText = isRogue ? '[THREAT]' : '[SAFE]';
    //     const confidence = Math.round((result.confidence || 0) * 100);

    //     return `
    //         <div style="background: rgba(0, 0, 0, 0.2); border-left: 4px solid ${statusColor}; padding: 15px; margin: 8px; border-radius: 0 8px 8px 0; font-family: 'Consolas', monospace;">
    //             <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px;">
    //                 <strong style="color: ${statusColor};">${statusText} ${result.prediction}</strong>
    //                 <span style="color: #7f8c8d; font-size: 0.9rem;">Packet #${result.record_index}</span>
    //             </div>

    //             <div style="display: grid; grid-template-columns: 1fr 1fr; gap: 15px; font-size: 0.9rem; color: #bdc3c7;">
    //                 <div>
    //                     <strong>Packet Parameters:</strong><br>
    //                     Frame Length: ${result.packet_data.frame_length}<br>
    //                     Signal: ${result.packet_data.signal_strength} dBm<br>
    //                     Source MAC: ${this.formatMacAddress(result.packet_data.source_mac)}<br>
    //                     Dest MAC: ${this.formatMacAddress(result.packet_data.dest_mac)}
    //                 </div>
    //                 <div>
    //                     <strong>ML Analysis:</strong><br>
    //                     Confidence: ${confidence}%<br>
    //                     Risk Level: ${result.risk_level.toUpperCase()}<br>
    //                     Attack Type: ${result.prediction_class}<br>
    //                     BSSID: ${this.formatMacAddress(result.packet_data.bssid)}
    //                 </div>
    //             </div>

    //             ${result.true_label ? `
    //             <div style="margin-top: 10px; font-size: 0.8rem; color: #7f8c8d;">
    //                 <strong>Validation:</strong> True Label: ${result.true_label} | 
    //                 Prediction: ${result.correct_prediction ? '✓ Correct' : '✗ Incorrect'}
    //             </div>
    //             ` : `
    //             <div style="margin-top: 10px; font-size: 0.8rem; color: #7f8c8d;">
    //                 <strong>Detection:</strong> AWID-2 packet-level analysis using Random Forest classifier
    //             </div>
    //             `}
    //         </div>
    //     `;
    // },

    // Cleanup function
    cleanup: function () {
        // Clear intervals
        Object.values(this.refreshIntervals).forEach(interval => {
            clearInterval(interval);
        });

        this.refreshIntervals = {};
        this.initialized = false;

        window.Helpers.debug('Dashboard cleaned up');
    }
};

window.fixPaginationNow = async function () {
    console.log('🔧 Global pagination fix...');
    return await window.Dashboard.recoverPagination();
};

// Initialize dashboard when DOM is loaded
document.addEventListener('DOMContentLoaded', function () {
    window.Dashboard.init();
    //notification indicator event
    if (window.NotificationIndicator) {
        window.NotificationIndicator.init();
    }
});

// Cleanup on page unload
window.addEventListener('beforeunload', function () {
    window.Dashboard.cleanup();
});
