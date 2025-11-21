// Authentication Manager Class
class AuthManager {
    constructor() {
        this.currentUser = null;
        this.apiBaseUrl = '/api';
    }

    async authenticatedFetch(url, options = {}) {
        const defaultOptions = {
            credentials: 'include',
            headers: {
                'Content-Type': 'application/json',
                ...options.headers
            },
            ...options
        };

        try {
            const response = await fetch(url, defaultOptions);

            // Check for authentication errors
            if (response.status === 401) {
                console.warn('Authentication required, redirecting to login...');
                window.location.href = '/login';
                throw new Error('Authentication required');
            }

            if (response.status === 403) {
                console.error('Access denied: insufficient permissions');
                if (window.Helpers) {
                    window.Helpers.showNotification('Access denied', 'error');
                }
                throw new Error('Access denied');
            }

            return response;
        } catch (error) {
            console.error('API request failed:', error);
            throw error;
        }
    }

    async checkAuth() {
        try {
            const response = await fetch('/api/auth/verify', {
                credentials: 'include'
            });
            const data = await response.json();

            if (data.authenticated && data.user) {
                this.currentUser = data.user;
            }

            return data.authenticated === true;
        } catch (error) {
            console.error('Auth check failed:', error);
            return false;
        }
    }

    async logout() {
        try {
            await fetch(`${this.apiBaseUrl}/auth/logout`, {
                method: 'POST',
                credentials: 'include'
            });
            localStorage.clear(); //clear local storage -- important for logout
        } catch (error) {
            console.error('Logout error:', error);
        } finally {
            window.location.href = '/login';
        }
    }
}

// API Service
window.API = {
    baseUrl: '/api',
    authManager: new AuthManager(),

    // ✅ NEW: Track active uploads to prevent duplicates
    _activeUploads: new Set(),

    async request(endpoint, options = {}) {
        const url = endpoint.startsWith('http') ? endpoint : `${this.baseUrl}${endpoint}`;
        return this.authManager.authenticatedFetch(url, options);
    },

    // Dataset Results
    async getDatasetResults(batchId, page = 1) {
        try {
            console.log(`API: Fetching batch ${batchId}, page ${page}`);
            const response = await this.request(`/dataset-results/${batchId}?page=${page}`);

            if (!response.ok) {
                throw new Error(`HTTP ${response.status}`);
            }

            return await response.json();
        } catch (error) {
            console.error('API Error:', error);
            throw error;
        }
    },

    // Health check
    async checkHealth() {
        try {
            const response = await fetch(`${this.baseUrl}/health`);
            return response.json();
        } catch (error) {
            console.error('Health check failed:', error);
            throw error;
        }
    },

    // Statistics
    async getStats() {
        try {
            const response = await this.request('/stats');
            return await response.json();
        } catch (error) {
            throw new Error(`Failed to fetch stats: ${error.message}`);
        }
    },

    // Alerts
    async getAlerts(limit = 25) {
        const response = await this.request(`/alerts?limit=${limit}`);
        return response.json();
    },

    // Recent detections
    async getDetections(limit = 50) {
        const response = await this.request(`/detections?limit=${limit}`);
        return response.json();
    },

    // Performance metrics
    async getPerformanceMetrics() {
        try {
            const response = await this.request('/performance');
            return await response.json();
        } catch (error) {
            throw new Error(`Failed to fetch performance metrics: ${error.message}`);
        }
    },

    // Chart data
    async getChartData() {
        try {
            const response = await this.request('/chart-data');
            return await response.json();
        } catch (error) {
            console.error('Chart data fetch error:', error);
            throw new Error(`Failed to fetch chart data: ${error.message}`);
        }
    },

    // Network detection
    async detectNetwork(networkData) {
        const response = await this.request('/detect', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(networkData)
        });
        return response.json();
    },

    // Upload dataset - ✅ FIXED with deduplication
    async uploadDataset(formData) {
        try {
            // ✅ CRITICAL FIX: Generate unique upload key
            const file = formData.get('file');
            if (!file) {
                throw new Error('No file provided');
            }

            const uploadKey = `${file.name}_${file.size}_${file.lastModified}`;

            // ✅ Check if this exact file is already being uploaded
            if (this._activeUploads.has(uploadKey)) {
                console.warn('🚫 DUPLICATE UPLOAD BLOCKED:', uploadKey);
                throw new Error('This file is already being uploaded. Please wait for the current upload to complete.');
            }

            // ✅ Mark as active
            this._activeUploads.add(uploadKey);
            console.log('🔒 UPLOAD LOCKED:', uploadKey);
            console.log('📤 Active uploads:', Array.from(this._activeUploads));

            console.log('API: Starting dataset upload...');

            // Don't set Content-Type header for FormData - browser will set it with boundary
            const response = await this.authManager.authenticatedFetch(`${this.baseUrl}/upload-dataset`, {
                method: 'POST',
                body: formData,
                // Remove Content-Type header for FormData
                headers: {}
            });

            const data = await response.json();
            console.log('API: Upload response received:', data);

            if (!response.ok) {
                const errorMessage = data.error || `Upload failed: ${response.statusText}`;
                throw new Error(errorMessage);
            }

            console.log('✅ UPLOAD COMPLETE:', uploadKey);
            return data;

        } catch (error) {
            console.error('API uploadDataset error:', error);

            if (error.name === 'TypeError' && error.message.includes('fetch')) {
                throw new Error('Network error: Could not connect to server.');
            } else if (error.message.includes('413') || error.message.includes('too large')) {
                throw new Error('File too large. Maximum size is 100MB.');
            } else if (error.message.includes('401') || error.message.includes('unauthorized')) {
                throw new Error('Authentication required. Please log in again.');
            } else {
                throw error;
            }
        } finally {
            // ✅ CRITICAL: Always remove the lock
            const file = formData.get('file');
            if (file) {
                const uploadKey = `${file.name}_${file.size}_${file.lastModified}`;
                this._activeUploads.delete(uploadKey);
                console.log('🔓 UPLOAD UNLOCKED:', uploadKey);
                console.log('📤 Active uploads:', Array.from(this._activeUploads));
            }
        }
    }
};