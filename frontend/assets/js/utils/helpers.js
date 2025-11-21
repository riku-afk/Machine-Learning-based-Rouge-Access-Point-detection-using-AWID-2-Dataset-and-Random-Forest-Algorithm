// Helper functions for the dashboard application
window.Helpers = {
    // Debug logging
    debug: function (message, data) {
        if (window.AppConfig && window.AppConfig.DEBUG) {
            console.log(`[DEBUG] ${message}`, data || '');
        }
    },

    // Error logging
    logError: function (message, error) {
        console.error(`[ERROR] ${message}`, error);

        // You could also send errors to a logging service here
        if (window.AppConfig && window.AppConfig.ERROR_REPORTING) {
            // Send to error reporting service
        }
    },

    // Show/hide elements
    showElement: function (element) {
        if (element) {
            element.classList.remove('helper-hide');
            element.classList.add('helper-show');
        }
    },

    hideElement: function (element) {
        if (element) {
            element.classList.remove('helper-show');
            element.classList.add('helper-hide');
        }
    },

    // Safely get nested object property
    safeGet: function (obj, path, defaultValue = null) {
        try {
            return path.split('.').reduce((current, key) => {
                return current && current[key] !== undefined ? current[key] : defaultValue;
            }, obj);
        } catch (e) {
            console.warn('safeGet error:', e);
            return defaultValue;
        }
    },

    // Safely parse JSON with error handling
    safeParseJSON: function (jsonString, defaultValue = null) {
        try {
            return JSON.parse(jsonString);
        } catch (e) {
            console.warn('Failed to parse JSON:', e);
            return defaultValue;
        }
    },

    // Format file size
    formatFileSize: function (bytes) {
        if (bytes === 0) return '0 Bytes';

        const k = 1024;
        const sizes = ['Bytes', 'KB', 'MB', 'GB'];
        const i = Math.floor(Math.log(bytes) / Math.log(k));

        return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
    },

    // Format date and time
    formatDateTime: function (timestamp) {
        if (!timestamp) return 'N/A';

        try {
            const date = new Date(timestamp);

            // Convert to Philippines timezone
            return date.toLocaleString('en-US', {
                timeZone: 'Asia/Manila',
                year: 'numeric',
                month: '2-digit',
                day: '2-digit',
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
                hour12: true
            });
        } catch (error) {
            return 'Invalid Date';
        }
    },

    formatTime: function (timestamp) {
        if (!timestamp) return 'N/A';

        try {
            const date = new Date(timestamp);

            // Convert to Philippines timezone
            return date.toLocaleTimeString('en-US', {
                timeZone: 'Asia/Manila',
                hour: '2-digit',
                minute: '2-digit',
                second: '2-digit',
                hour12: false
            });
        } catch (error) {
            return 'Invalid Time';
        }
    },

    // Show notification
    showNotification: function (message, type = 'info', duration = 5000) {
        const notification = document.createElement('div');
        notification.className = `notification notification-${type}`;

        // Support multi-line messages with proper formatting
        const formattedMessage = message.split('\n').map(line => {
            if (line.trim() === '') return '<br>';
            return `<div>${line}</div>`;
        }).join('');

        notification.innerHTML = `
        <div class="notification-content">
            <span class="notification-icon">${this.getNotificationIcon(type)}</span>
            <div class="notification-message">${formattedMessage}</div>
            <button class="notification-close" onclick="this.parentElement.parentElement.remove()">✕</button>
        </div>
    `;

        document.body.appendChild(notification);

        // Trigger animation
        setTimeout(() => notification.classList.add('show'), 10);

        // Auto-remove after duration
        if (duration > 0) {
            setTimeout(() => {
                notification.classList.remove('show');
                setTimeout(() => notification.remove(), 300);
            }, duration);
        }

        console.log(`📢 Notification: [${type.toUpperCase()}] ${message.split('\n')[0]}`);
    },

    getNotificationIcon: function (type) {
        const icons = {
            'success': '✓',
            'error': '✕',
            'warning': '⚠',
            'info': 'ℹ'
        };
        return icons[type] || 'ℹ';
    },

    // Show auth notification (special styling)
    showAuthNotification: function (message, type = 'success') {
        const notification = document.createElement('div');
        notification.className = 'auth-notification';
        notification.textContent = `🔒 ${message}`;

        document.body.appendChild(notification);

        setTimeout(() => {
            if (document.body.contains(notification)) {
                notification.classList.add('fade-out');
                setTimeout(() => {
                    if (document.body.contains(notification)) {
                        document.body.removeChild(notification);
                    }
                }, 300);
            }
        }, 3000);
    },

    // Escape HTML to prevent XSS
    escapeHtml: function (unsafe) {
        return unsafe
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#039;");
    },

    // Generate random ID
    generateId: function (prefix = 'id') {
        return prefix + '_' + Math.random().toString(36).substr(2, 9);
    },

    // Deep clone object
    deepClone: function (obj) {
        if (obj === null || typeof obj !== 'object') return obj;
        if (obj instanceof Date) return new Date(obj.getTime());
        if (obj instanceof Array) return obj.map(item => this.deepClone(item));
        if (typeof obj === 'object') {
            const clonedObj = {};
            for (let key in obj) {
                if (obj.hasOwnProperty(key)) {
                    clonedObj[key] = this.deepClone(obj[key]);
                }
            }
            return clonedObj;
        }
    },

    // Throttle function execution
    throttle: function (func, wait) {
        let timeout;
        return function executedFunction(...args) {
            const later = () => {
                clearTimeout(timeout);
                func(...args);
            };
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
        };
    },

    // Debounce function execution
    debounce: function (func, wait, immediate) {
        let timeout;
        return function executedFunction(...args) {
            const later = () => {
                timeout = null;
                if (!immediate) func(...args);
            };
            const callNow = immediate && !timeout;
            clearTimeout(timeout);
            timeout = setTimeout(later, wait);
            if (callNow) func(...args);
        };
    },

    // Format number with commas
    formatNumber: function (num) {
        if (num === null || num === undefined) return 'N/A';
        return num.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    },

    // Calculate percentage
    calculatePercentage: function (value, total, decimals = 1) {
        if (!total || total === 0) return '0%';
        return ((value / total) * 100).toFixed(decimals) + '%';
    },

    // Validate email format
    validateEmail: function (email) {
        const re = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
        return re.test(email);
    },

    // Get cookie value
    getCookie: function (name) {
        const value = `; ${document.cookie}`;
        const parts = value.split(`; ${name}=`);
        if (parts.length === 2) {
            return parts.pop().split(';').shift();
        }
        return null;
    },

    // Set cookie
    setCookie: function (name, value, days) {
        let expires = "";
        if (days) {
            const date = new Date();
            date.setTime(date.getTime() + (days * 24 * 60 * 60 * 1000));
            expires = "; expires=" + date.toUTCString();
        }
        document.cookie = name + "=" + value + expires + "; path=/";
    },

    // Delete cookie
    deleteCookie: function (name) {
        document.cookie = name + "=; expires=Thu, 01 Jan 1970 00:00:00 UTC; path=/;";
    },

    // Check if element is in viewport
    isInViewport: function (element) {
        const rect = element.getBoundingClientRect();
        return (
            rect.top >= 0 &&
            rect.left >= 0 &&
            rect.bottom <= (window.innerHeight || document.documentElement.clientHeight) &&
            rect.right <= (window.innerWidth || document.documentElement.clientWidth)
        );
    },

    // Smooth scroll to element
    scrollToElement: function (element, offset = 0) {
        if (!element) return;

        const elementPosition = element.offsetTop - offset;
        window.scrollTo({
            top: elementPosition,
            behavior: 'smooth'
        });
    },

    // Copy text to clipboard
    copyToClipboard: function (text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        } else {
            // Fallback for older browsers
            const textArea = document.createElement('textarea');
            textArea.value = text;
            textArea.className = 'clipboard-fallback-textarea';

            document.body.appendChild(textArea);
            textArea.focus();
            textArea.select();

            try {
                document.execCommand('copy');
                textArea.remove();
                return Promise.resolve();
            } catch (error) {
                textArea.remove();
                return Promise.reject(error);
            }
        }
    },

    // Format MAC address for display
    formatMacAddress: function (mac) {
        if (!mac || mac === 'N/A' || mac === 'null' || mac === null) {
            return 'N/A';
        }

        // If it's a numeric value, try to convert back to MAC format
        if (typeof mac === 'number' || (typeof mac === 'string' && !isNaN(mac) && !mac.includes(':'))) {
            try {
                const hexStr = parseInt(mac).toString(16).padStart(12, '0');
                return hexStr.match(/.{2}/g).join(':').toUpperCase();
            } catch (e) {
                return 'N/A';
            }
        }

        return mac;
    }
};