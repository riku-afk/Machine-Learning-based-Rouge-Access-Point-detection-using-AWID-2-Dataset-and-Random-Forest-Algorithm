// Application Configuration
window.AppConfig = {
    // API Configuration
    API_BASE: window.location.origin + '/api',

    // WebSocket Configuration
    WEBSOCKET_URL: window.location.origin,

    // Refresh Intervals (in milliseconds)
    STATS_REFRESH_INTERVAL: 30000, // 30 seconds
    ALERTS_REFRESH_INTERVAL: 30000, // 30 seconds

    // File Upload Configuration
    MAX_FILE_SIZE: 100 * 1024 * 1024, // 100MB
    ALLOWED_FILE_TYPES: ['text/csv', 'application/json', 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'application/vnd.ms-excel'],
    ALLOWED_EXTENSIONS: ['csv', 'json', 'xlsx', 'xls'],

    // UI Configuration
    MAX_ALERTS_DISPLAY: 25,
    MAX_SCAN_RESULTS_DISPLAY: 20,
    MAX_UPLOAD_RESULTS_DISPLAY: 200,

    // Network Scanning Configuration
    SCAN_TIMEOUT: 60000, // 60 seconds
    SCAN_STATUS_CHECK_INTERVAL: 2000, // 2 seconds

    // Chart Configuration
    CHART_ANIMATION_DURATION: 1000,
    CHART_RESPONSIVE: true,

    // System Status
    STATUS_CHECK_INTERVAL: 10000, // 10 seconds

    // Debug Mode
    DEBUG: false
};