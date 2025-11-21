window.Charts = {
    trendChart: null,
    attackTypeChart: null,
    userActivityChart: null,
    chartInitialized: false,

    // Initialize all charts
    init() {
        console.log('📊 Initializing Charts component...');

        if (typeof Chart === 'undefined') {
            console.error('❌ Chart.js library not loaded');
            setTimeout(() => this.init(), 1000);
            return;
        }

        this.setupTrendChart();
        this.setupAttackTypeChart();
        this.setupUserActivityChart();
        this.loadChartData();
        window.Helpers.debug('Charts component initialized');
    },

    // Load all chart data from API
    async loadChartData() {
        try {
            console.log('📊 Loading chart data from API...');

            // Load detection trends
            const trendResponse = await window.API.getChartData();
            if (trendResponse && !trendResponse.error) {
                this.updateTrendChart(trendResponse);
            }

            // Load attack type distribution
            await this.loadAttackTypeData();

            // Load user activity data (admin only)
            if (window.roleManager && window.roleManager.isUserAdmin()) {
                await this.loadUserActivityData();
            }

        } catch (error) {
            console.error('❌ Error loading chart data:', error);
        }
    },

    // ============================================================
    // ATTACK TYPE DISTRIBUTION CHART (Bar Chart)
    // ============================================================
    setupAttackTypeChart() {
        console.log('📊 Setting up attack type distribution chart...');

        const canvas = document.getElementById('attack-type-chart');
        if (!canvas) {
            console.warn('⚠️ Attack type chart canvas not found');
            return;
        }

        const ctx = canvas.getContext('2d');

        // Destroy existing chart if it exists
        if (this.attackTypeChart) {
            this.attackTypeChart.destroy();
        }

        try {
            this.attackTypeChart = new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: ['Normal Traffic', 'Flooding', 'Injection', 'Impersonation'],
                    datasets: [{
                        label: 'Packet Count',
                        data: [0, 0, 0, 0],
                        backgroundColor: [
                            'rgba(0, 255, 136, 0.7)',   // Normal - Green
                            'rgba(231, 76, 60, 0.7)',   // Flooding - Red
                            'rgba(243, 156, 18, 0.7)',  // Injection - Orange
                            'rgba(155, 89, 182, 0.7)'   // Impersonation - Purple
                        ],
                        borderColor: [
                            '#00ff88',
                            '#e74c3c',
                            '#f39c12',
                            '#9b59b6'
                        ],
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    indexAxis: 'y', // Horizontal bar chart
                    plugins: {
                        legend: {
                            display: false
                        },
                        tooltip: {
                            backgroundColor: 'rgba(0, 0, 0, 0.9)',
                            titleColor: '#00ff88',
                            bodyColor: '#ecf0f1',
                            borderColor: '#00ff88',
                            borderWidth: 1,
                            cornerRadius: 8,
                            titleFont: {
                                family: 'Consolas',
                                size: 14,
                                weight: 'bold'
                            },
                            bodyFont: {
                                family: 'Consolas',
                                size: 12
                            },
                            callbacks: {
                                label: function (context) {
                                    return `Packets: ${context.raw.toLocaleString()}`;
                                }
                            }
                        }
                    },
                    scales: {
                        x: {
                            beginAtZero: true,
                            ticks: {
                                color: '#bdc3c7',
                                font: {
                                    family: 'Consolas',
                                    size: 10
                                },
                                callback: function (value) {
                                    return value.toLocaleString();
                                }
                            },
                            grid: {
                                color: 'rgba(0, 255, 136, 0.1)',
                                drawBorder: false
                            },
                            title: {
                                display: true,
                                text: 'Number of Packets',
                                color: '#ffffffff',
                                font: {
                                    family: 'Consolas',
                                    size: 12,
                                    weight: 'bold'
                                }
                            }
                        },
                        y: {
                            ticks: {
                                color: '#ecf0f1',
                                font: {
                                    family: 'Consolas',
                                    size: 11,
                                    weight: 'bold'
                                }
                            },
                            grid: {
                                display: false
                            }
                        }
                    },
                    animation: {
                        duration: 1000,
                        easing: 'easeInOutQuart'
                    }
                }
            });

            console.log('✅ Attack type chart initialized');
        } catch (error) {
            console.error('❌ Error creating attack type chart:', error);
        }
    },

    async loadAttackTypeData() {
        try {
            console.log('📊 Loading attack type distribution data...');

            // Fetch attack type statistics from database
            const response = await window.API.authManager.authenticatedFetch('/api/attack-type-stats');
            const data = await response.json();

            if (data && !data.error) {
                this.updateAttackTypeChart(data);
            } else {
                console.warn('⚠️ No attack type data received');
                // Show sample data if no real data
                this.updateAttackTypeChart({
                    normal: 0,
                    flooding: 0,
                    injection: 0,
                    impersonation: 0
                });
            }
        } catch (error) {
            console.error('❌ Error loading attack type data:', error);
            // Initialize with zeros on error
            this.updateAttackTypeChart({
                normal: 0,
                flooding: 0,
                injection: 0,
                impersonation: 0
            });
        }
    },

    updateAttackTypeChart(data) {
        if (!this.attackTypeChart) {
            console.warn('⚠️ Attack type chart not initialized');
            return;
        }

        try {
            const counts = [
                data.normal || 0,
                data.flooding || 0,
                data.injection || 0,
                data.impersonation || 0
            ];

            this.attackTypeChart.data.datasets[0].data = counts;
            this.attackTypeChart.update('active');

            console.log('✅ Attack type chart updated:', counts);
        } catch (error) {
            console.error('❌ Error updating attack type chart:', error);
        }
    },

    // ============================================================
    // USER ACTIVITY CHART (Doughnut Chart with Bar Overlay)
    // ============================================================
    setupUserActivityChart() {
        console.log('📊 Setting up user activity chart...');

        const canvas = document.getElementById('user-activity-chart');
        if (!canvas) {
            console.warn('⚠️ User activity chart canvas not found');
            return;
        }

        const ctx = canvas.getContext('2d');

        // Destroy existing chart if it exists
        if (this.userActivityChart) {
            this.userActivityChart.destroy();
        }

        try {
            this.userActivityChart = new Chart(ctx, {
                type: 'bar',
                data: {
                    labels: [],
                    datasets: [{
                        label: 'Total Packets Uploaded',
                        data: [],
                        backgroundColor: 'rgba(52, 152, 219, 0.7)',
                        borderColor: '#3498db',
                        borderWidth: 2
                    }]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    plugins: {
                        legend: {
                            display: true,
                            position: 'top',
                            labels: {
                                color: '#ecf0f1',
                                font: {
                                    family: 'Consolas',
                                    size: 12
                                }
                            }
                        },
                        tooltip: {
                            backgroundColor: 'rgba(0, 0, 0, 0.9)',
                            titleColor: '#ffffffff',
                            bodyColor: '#ecf0f1',
                            borderColor: '#00ff88',
                            borderWidth: 1,
                            cornerRadius: 8,
                            titleFont: {
                                family: 'Consolas',
                                size: 14,
                                weight: 'bold'
                            },
                            bodyFont: {
                                family: 'Consolas',
                                size: 12
                            },
                            callbacks: {
                                title: function (context) {
                                    return `User: ${context[0].label}`;
                                },
                                label: function (context) {
                                    return `Packets: ${context.raw.toLocaleString()}`;
                                }
                            }
                        }
                    },
                    scales: {
                        x: {
                            ticks: {
                                color: '#bdc3c7',
                                font: {
                                    family: 'Consolas',
                                    size: 10
                                },
                                maxRotation: 45,
                                minRotation: 45
                            },
                            grid: {
                                display: false
                            }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: {
                                color: '#bdc3c7',
                                font: {
                                    family: 'Consolas',
                                    size: 10
                                },
                                callback: function (value) {
                                    return value.toLocaleString();
                                }
                            },
                            grid: {
                                color: 'rgba(0, 255, 136, 0.1)',
                                drawBorder: false
                            },
                            title: {
                                display: true,
                                text: 'Total Packets Uploaded',
                                color: '#ffffffff',
                                font: {
                                    family: 'Consolas',
                                    size: 12,
                                    weight: 'bold'
                                }
                            }
                        }
                    },
                    animation: {
                        duration: 1000,
                        easing: 'easeInOutQuart'
                    }
                }
            });

            console.log('✅ User activity chart initialized');
        } catch (error) {
            console.error('❌ Error creating user activity chart:', error);
        }
    },

    async loadUserActivityData() {
        try {
            console.log('📊 Loading user activity data...');

            // Fetch user activity statistics from database
            const response = await window.API.authManager.authenticatedFetch('/api/user-activity-stats');
            const data = await response.json();

            if (data && !data.error && data.users) {
                this.updateUserActivityChart(data.users);
            } else {
                console.warn('⚠️ No user activity data received');
                this.updateUserActivityChart([]);
            }
        } catch (error) {
            console.error('❌ Error loading user activity data:', error);
            this.updateUserActivityChart([]);
        }
    },

    updateUserActivityChart(users) {
        if (!this.userActivityChart) {
            console.warn('⚠️ User activity chart not initialized');
            return;
        }

        try {
            // Sort users by total uploads (descending)
            const sortedUsers = users.sort((a, b) => b.total_uploads - a.total_uploads);

            // Take top 10 users to avoid overcrowding
            const topUsers = sortedUsers.slice(0, 10);

            const usernames = topUsers.map(u => u.username);
            const uploads = topUsers.map(u => u.total_uploads);

            this.userActivityChart.data.labels = usernames;
            this.userActivityChart.data.datasets[0].data = uploads;
            this.userActivityChart.update('active');

            console.log('✅ User activity chart updated:', {
                users: usernames.length,
                totalUploads: uploads.reduce((a, b) => a + b, 0)
            });
        } catch (error) {
            console.error('❌ Error updating user activity chart:', error);
        }
    },

    // ============================================================
    // EXISTING TREND CHART (Keep your original implementation)
    // ============================================================
    setupTrendChart() {
        console.log('📊 Setting up trend chart...');

        const canvas = document.getElementById('trend-chart');
        if (!canvas) {
            console.error('❌ Trend chart canvas not found');
            return;
        }

        const ctx = canvas.getContext('2d');

        if (this.trendChart) {
            this.trendChart.destroy();
        }

        try {
            this.trendChart = new Chart(ctx, {
                type: 'line',
                data: {
                    labels: [],
                    datasets: [
                        {
                            label: 'Safe Network Packets',
                            data: [],
                            borderColor: '#00ff88',
                            backgroundColor: 'rgba(0, 255, 136, 0.1)',
                            fill: true,
                            tension: 0.4,
                            borderWidth: 2,
                            pointRadius: 6,
                            pointHoverRadius: 8,
                            pointBackgroundColor: '#00ff88',
                            pointBorderColor: '#ffffff',
                            pointBorderWidth: 2,
                            showLine: true
                        },
                        {
                            label: 'Threat Network Packets',
                            data: [],
                            borderColor: '#e74c3c',
                            backgroundColor: 'rgba(231, 76, 60, 0.1)',
                            fill: true,
                            tension: 0.4,
                            borderWidth: 2,
                            pointRadius: 6,
                            pointHoverRadius: 8,
                            pointBackgroundColor: '#e74c3c',
                            pointBorderColor: '#ffffff',
                            pointBorderWidth: 2,
                            showLine: true
                        }
                    ]
                },
                options: {
                    responsive: true,
                    maintainAspectRatio: false,
                    interaction: {
                        intersect: false,
                        mode: 'index'
                    },
                    plugins: {
                        legend: {
                            position: 'top',
                            labels: {
                                color: '#ecf0f1',
                                font: {
                                    family: 'Consolas',
                                    size: 12
                                },
                                usePointStyle: true,
                                padding: 20
                            }
                        },
                        tooltip: {
                            backgroundColor: 'rgba(0, 0, 0, 0.9)',
                            titleColor: '#00ff88',
                            bodyColor: '#ecf0f1',
                            borderColor: '#00ff88',
                            borderWidth: 1,
                            cornerRadius: 8,
                            titleFont: {
                                family: 'Consolas',
                                size: 14,
                                weight: 'bold'
                            },
                            bodyFont: {
                                family: 'Consolas',
                                size: 12
                            },
                            callbacks: {
                                title: function (context) {
                                    return `Time: ${context[0].label}`;
                                },
                                label: function (context) {
                                    return `${context.dataset.label}: ${context.raw} networks`;
                                }
                            }
                        }
                    },
                    scales: {
                        x: {
                            type: 'category',
                            ticks: {
                                color: '#bdc3c7',
                                font: {
                                    family: 'Consolas',
                                    size: 10
                                },
                                maxRotation: 45,
                                minRotation: 0
                            },
                            grid: {
                                color: 'rgba(0, 255, 136, 0.1)',
                                drawBorder: false
                            },
                            title: {
                                display: true,
                                text: 'Time (Hours)',
                                color: '#ffffffff',
                                font: {
                                    family: 'Consolas',
                                    size: 12,
                                    weight: 'bold'
                                }
                            }
                        },
                        y: {
                            beginAtZero: true,
                            ticks: {
                                stepSize: 1,
                                color: '#bdc3c7',
                                font: {
                                    family: 'Consolas',
                                    size: 10
                                },
                                callback: function (value) {
                                    return Math.floor(value);
                                }
                            },
                            grid: {
                                color: 'rgba(0, 255, 136, 0.1)',
                                drawBorder: false
                            },
                            title: {
                                display: true,
                                text: 'Network Count',
                                color: '#ffffff',
                                font: {
                                    family: 'Consolas',
                                    size: 12,
                                    weight: 'bold'
                                }
                            }
                        }
                    },
                    animation: {
                        duration: 1000,
                        easing: 'easeInOutQuart'
                    }
                }
            });

            this.chartInitialized = true;
            console.log('✅ Trend chart initialized successfully');

        } catch (error) {
            console.error('❌ Error creating trend chart:', error);
        }
    },

    updateTrendChart(data) {
        if (!this.trendChart) {
            console.warn('⚠️ Trend chart not initialized');
            return;
        }

        try {
            let chartData = this.parseChartData(data);
            chartData = this.validateChartData(chartData);

            this.trendChart.data.labels = chartData.labels;
            this.trendChart.data.datasets[0].data = chartData.legitimate;
            this.trendChart.data.datasets[1].data = chartData.rogue;

            this.trendChart.update('active');

            console.log('✅ Trend chart updated successfully');
        } catch (error) {
            console.error('❌ Chart update error:', error);
        }
    },

    parseChartData(data) {
        let chartData = {
            labels: [],
            legitimate: [],
            rogue: []
        };

        // ✅ NEW: Support batch-based data structure
        if (data.by_batch && typeof data.by_batch === 'object') {
            return {
                labels: data.by_batch.labels || [],
                legitimate: data.by_batch.legitimate || data.by_batch.safe_networks || [],
                rogue: data.by_batch.rogue || data.by_batch.threat_networks || []
            };
        }

        // ✅ Fallback: Support time-based data (backward compatibility)
        if (data.hourly && typeof data.hourly === 'object' && !Array.isArray(data.hourly)) {
            return {
                labels: data.hourly.labels || [],
                legitimate: data.hourly.legitimate || data.hourly.safe_networks || [],
                rogue: data.hourly.rogue || data.hourly.threat_networks || []
            };
        }

        return chartData;
    },

    validateChartData(chartData) {
        chartData.labels = Array.isArray(chartData.labels) ? chartData.labels : [];
        chartData.legitimate = Array.isArray(chartData.legitimate) ? chartData.legitimate : [];
        chartData.rogue = Array.isArray(chartData.rogue) ? chartData.rogue : [];

        // ✅ NEW: Better fallback for empty data
        if (chartData.labels.length === 0) {
            // Show "No data" state instead of placeholder time labels
            chartData.labels = ['No Uploads Yet'];
            chartData.legitimate = [0];
            chartData.rogue = [0];
            return chartData;
        }

        const targetLength = chartData.labels.length;
        while (chartData.legitimate.length < targetLength) chartData.legitimate.push(0);
        while (chartData.rogue.length < targetLength) chartData.rogue.push(0);

        return chartData;
    },
    destroyCharts() {
        if (this.trendChart) this.trendChart.destroy();
        if (this.attackTypeChart) this.attackTypeChart.destroy();
        if (this.userActivityChart) this.userActivityChart.destroy();

        this.trendChart = null;
        this.attackTypeChart = null;
        this.userActivityChart = null;
        this.chartInitialized = false;

        console.log('📊 All charts destroyed');
    }
};