window.NotificationIndicator = {
    unreadCount: 0,
    hasUrgentAlerts: false,
    hasThreatWarning: false,

    init() {
        console.log('🔔 Notification Badge initialized');
        this.loadUnreadCount();
        this.setupWebSocketListeners();
    },

    async loadUnreadCount() {
        try {
            const response = await window.API.authManager.authenticatedFetch('/api/alerts/unread-count');
            const data = await response.json();

            if (data.success) {
                this.updateBadge(data.unread_count, data.has_high_severity);
            }
        } catch (error) {
            console.error('Failed to load unread count:', error);
        }
    },

    setupWebSocketListeners() {
        if (window.WebSocketService && window.WebSocketService.socket) {
            const socket = window.WebSocketService.socket;

            // Handle threat summary
            socket.on('threat_summary', (summary) => {
                this.showThreatWarning();
            });

            socket.on('alert_resolved', () => {
                this.loadUnreadCount();
            });

            socket.on('alerts_marked_read', () => {
                this.loadUnreadCount();
            });
        }
    },

    // Show red warning badge (no number)
    showThreatWarning() {
        this.hasThreatWarning = true;

        const badge = document.getElementById('notification-indicator');
        const countElement = document.getElementById('notification-count');

        if (!badge || !countElement) return;

        // Show badge with just red dot (no number)
        badge.classList.add('visible', 'urgent', 'threat-warning');
        countElement.textContent = '';

        console.log('🔴 Threat warning badge activated');
    },

    updateBadge(count, hasUrgent = false) {
        this.unreadCount = count;
        this.hasUrgentAlerts = hasUrgent;

        const badge = document.getElementById('notification-indicator');
        const countElement = document.getElementById('notification-count');

        if (!badge || !countElement) return;

        if (count > 0 || this.hasThreatWarning) {
            // Show badge
            badge.classList.add('visible');

            // Remove all variant classes first
            badge.classList.remove('single-digit', 'large-count', 'threat-warning');

            if (this.hasThreatWarning || hasUrgent) {
                badge.classList.add('urgent');

                if (this.hasThreatWarning && count === 0) {
                    // Just show threat indicator, no number
                    badge.classList.add('threat-warning');
                    countElement.textContent = '';
                } else {
                    // Show exclamation for threats with count
                    countElement.textContent = '';
                }
            } else {
                badge.classList.remove('urgent');

                // Apply size classes based on count
                if (count > 99) {
                    badge.classList.add('large-count');
                    countElement.textContent = '';
                } else if (count < 10) {
                    badge.classList.add('single-digit');
                    countElement.textContent = '';
                } else {
                    countElement.textContent = '';
                }
            }

            console.log(`🔔 Badge: ${count > 0 ? count + ' unread' : 'threat warning'}${hasUrgent ? ' (URGENT)' : ''}`);
        } else {
            // Hide badge completely
            badge.classList.remove('visible', 'urgent', 'single-digit', 'large-count', 'threat-warning');
            countElement.textContent = '';
            console.log('🔕 Badge hidden - no alerts');
        }
    },

    async markAllAsRead() {
        try {
            const response = await window.API.authManager.authenticatedFetch(
                '/api/alerts/mark-read',
                { method: 'POST' }
            );

            const data = await response.json();

            if (data.success) {
                this.hasThreatWarning = false; // Clear warning
                this.updateBadge(0, false);
                console.log('✅ All alerts marked as read');
            }
        } catch (error) {
            console.error('Failed to mark alerts as read:', error);
        }
    },

    getUnreadCount() {
        return this.unreadCount;
    }
};