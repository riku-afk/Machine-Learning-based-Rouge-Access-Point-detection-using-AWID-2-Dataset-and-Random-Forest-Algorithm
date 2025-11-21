/**
 * ML Explainability UI Component
 * Displays SHAP explanations and attack pattern detection
 */

window.ExplainerUI = {

    /**
     * Create explanation display for a detection result
     */
    createExplanationCard: function (explanation) {
        if (!explanation) {
            return '<div class="explanation-unavailable">No explanation available</div>';
        }

        const isPrediction = explanation.prediction === 1;
        const borderColor = isPrediction ? '#e74c3c' : '#00ff88';

        return `
            <div class="explanation-card" style="
                border: 1px solid ${borderColor};
                border-radius: 8px;
                padding: 15px;
                margin-top: 10px;
                background: rgba(0, 0, 0, 0.3);
                font-family: 'Consolas', monospace;
            ">
                ${this.createExplanationHeader(explanation)}
                ${this.createTopFeatures(explanation)}
                ${this.createDetectedPatterns(explanation)}
                ${this.createNaturalLanguageSummary(explanation)}
            </div>
        `;
    },

    /**
     * Create explanation header
     */
    createExplanationHeader: function (explanation) {
        const methodBadge = this.getMethodBadge(explanation.explanation_method);

        return `
            <div class="explanation-header" style="
                display: flex;
                justify-content: space-between;
                align-items: center;
                margin-bottom: 15px;
                padding-bottom: 10px;
                border-bottom: 1px solid rgba(0, 255, 136, 0.2);
            ">
                <div style="display: flex; align-items: center; gap: 10px;">
                    <span style="color: #00ff88; font-weight: bold; font-size: 1.1rem;">
                        🔍 ML Explanation
                    </span>
                    ${methodBadge}
                </div>
                <span style="color: #7f8c8d; font-size: 0.85rem;">
                    ${explanation.prediction_label}
                </span>
            </div>
        `;
    },

    /**
     * Get method badge (SHAP or Feature Importance)
     */
    getMethodBadge: function (method) {
        if (method === 'SHAP') {
            return `
                <span style="
                    background: rgba(0, 255, 136, 0.2);
                    color: #00ff88;
                    padding: 3px 8px;
                    border-radius: 4px;
                    font-size: 0.75rem;
                    border: 1px solid #00ff88;
                ">SHAP</span>
            `;
        } else if (method === 'Feature Importance') {
            return `
                <span style="
                    background: rgba(52, 152, 219, 0.2);
                    color: #3498db;
                    padding: 3px 8px;
                    border-radius: 4px;
                    font-size: 0.75rem;
                    border: 1px solid #3498db;
                ">Feature Importance</span>
            `;
        }
        return '';
    },

    /**
     * Create top contributing features section
     */
    createTopFeatures: function (explanation) {
        const features = explanation.top_contributing_features || [];

        if (features.length === 0) {
            return '';
        }

        const topFeatures = features.slice(0, 5); // Show top 5

        return `
            <div class="top-features" style="margin-bottom: 15px;">
                <div style="
                    color: #00ff88;
                    font-weight: bold;
                    margin-bottom: 10px;
                    font-size: 0.95rem;
                ">
                    📊 Key Contributing Factors
                </div>
                <div class="features-list">
                    ${topFeatures.map((feat, idx) => this.createFeatureRow(feat, idx)).join('')}
                </div>
            </div>
        `;
    },

    /**
     * Create individual feature row
     */
    createFeatureRow: function (feature, index) {
        const isPositive = feature.contribution > 0 || feature.impact?.includes('increase');
        const impactColor = isPositive ? '#e74c3c' : '#00ff88';
        const arrow = isPositive ? '↑' : '↓';

        // Get impact percentage
        const impactPercent = feature.impact_percentage ||
            (feature.importance ? feature.importance * 100 : 0);

        const barWidth = Math.min(Math.abs(impactPercent), 100);

        return `
            <div class="feature-row" style="
                margin-bottom: 8px;
                padding: 8px;
                background: rgba(0, 0, 0, 0.2);
                border-radius: 4px;
                border-left: 3px solid ${impactColor};
            ">
                <div style="
                    display: flex;
                    justify-content: space-between;
                    align-items: center;
                    margin-bottom: 5px;
                ">
                    <div style="flex: 1;">
                        <span style="color: #ecf0f1; font-weight: bold; font-size: 0.9rem;">
                            ${index + 1}. ${feature.feature}
                        </span>
                        <span style="color: #7f8c8d; font-size: 0.8rem; margin-left: 8px;">
                            ${feature.value}
                        </span>
                    </div>
                    <div style="
                        color: ${impactColor};
                        font-weight: bold;
                        font-size: 0.85rem;
                        display: flex;
                        align-items: center;
                        gap: 5px;
                    ">
                        <span>${arrow}</span>
                        <span>${impactPercent.toFixed(0)}%</span>
                    </div>
                </div>
                <div style="
                    height: 4px;
                    background: rgba(127, 140, 141, 0.2);
                    border-radius: 2px;
                    overflow: hidden;
                ">
                    <div style="
                        height: 100%;
                        width: ${barWidth}%;
                        background: ${impactColor};
                        transition: width 0.3s ease;
                    "></div>
                </div>
                <div style="
                    color: #95a5a6;
                    font-size: 0.75rem;
                    margin-top: 3px;
                ">
                    ${feature.impact || feature.description || ''}
                </div>
            </div>
        `;
    },

    /**
     * Create detected patterns section
     */
    createDetectedPatterns: function (explanation) {
        const patterns = explanation.detected_patterns || [];

        if (patterns.length === 0) {
            return '';
        }

        return `
            <div class="detected-patterns" style="margin-bottom: 15px;">
                <div style="
                    color: #e74c3c;
                    font-weight: bold;
                    margin-bottom: 10px;
                    font-size: 0.95rem;
                ">
                    ⚠️ Attack Patterns Detected
                </div>
                <div class="patterns-list">
                    ${patterns.map(pattern => this.createPatternCard(pattern)).join('')}
                </div>
            </div>
        `;
    },

    /**
     * Create individual pattern card
     */
    createPatternCard: function (pattern) {
        const severityColors = {
            'high': '#e74c3c',
            'medium': '#f39c12',
            'low': '#95a5a6'
        };

        const severityColor = severityColors[pattern.severity] || '#95a5a6';
        const severityIcon = pattern.severity === 'high' ? '🔴' :
            pattern.severity === 'medium' ? '🟠' : '🟡';

        return `
            <div class="pattern-card" style="
                padding: 10px;
                margin-bottom: 8px;
                background: rgba(231, 76, 60, 0.1);
                border: 1px solid ${severityColor};
                border-radius: 4px;
            ">
                <div style="
                    display: flex;
                    justify-content: space-between;
                    align-items: flex-start;
                    margin-bottom: 5px;
                ">
                    <div style="
                        color: ${severityColor};
                        font-weight: bold;
                        font-size: 0.9rem;
                    ">
                        ${pattern.pattern}
                    </div>
                    <span style="
                        padding: 2px 6px;
                        border-radius: 3px;
                        font-size: 0.7rem;
                        background: ${severityColor}22;
                        color: ${severityColor};
                        border: 1px solid ${severityColor};
                    ">
                        ${severityIcon} ${pattern.severity.toUpperCase()}
                    </span>
                </div>
                <div style="color: #bdc3c7; font-size: 0.8rem; margin-bottom: 3px;">
                    ${pattern.indicator}
                </div>
                <div style="color: #95a5a6; font-size: 0.75rem;">
                    ${pattern.description}
                </div>
            </div>
        `;
    },

    /**
     * Create natural language summary section
     */
    createNaturalLanguageSummary: function (explanation) {
        const summary = explanation.natural_language_summary;

        if (!summary) {
            return '';
        }

        const isThreaat = explanation.prediction === 1;
        const bgColor = isThreaat ? 'rgba(231, 76, 60, 0.1)' : 'rgba(0, 255, 136, 0.1)';
        const borderColor = isThreaat ? '#e74c3c' : '#00ff88';

        return `
            <div class="explanation-summary" style="
                padding: 12px;
                background: ${bgColor};
                border: 1px solid ${borderColor};
                border-radius: 6px;
                margin-top: 10px;
            ">
                <div style="
                    color: #ecf0f1;
                    font-size: 0.9rem;
                    line-height: 1.5;
                ">
                    ${summary}
                </div>
            </div>
        `;
    },

    /**
     * Create explanation button for result cards
     */
    createExplanationButton: function (detectionId, hasExplanation) {
        if (!hasExplanation) {
            return `
                <button class="explanation-btn" disabled style="
                    padding: 6px 12px;
                    background: rgba(127, 140, 141, 0.2);
                    border: 1px solid #7f8c8d;
                    border-radius: 4px;
                    color: #7f8c8d;
                    font-size: 0.8rem;
                    cursor: not-allowed;
                    font-family: 'Consolas', monospace;
                ">
                    No Explanation
                </button>
            `;
        }

        return `
            <button 
                class="explanation-btn" 
                data-detection-id="${detectionId}"
                style="
                    padding: 6px 12px;
                    background: rgba(0, 255, 136, 0.2);
                    border: 1px solid #00ff88;
                    border-radius: 4px;
                    color: #00ff88;
                    font-size: 0.8rem;
                    cursor: pointer;
                    font-family: 'Consolas', monospace;
                    transition: all 0.3s ease;
                "
                onmouseover="this.style.background='rgba(0, 255, 136, 0.3)'"
                onmouseout="this.style.background='rgba(0, 255, 136, 0.2)'"
            >
                🔍 View Explanation
            </button>
        `;
    },

    /**
     * Toggle explanation visibility in a card
     */
    toggleExplanation: async function (detectionId, containerElement) {
        const explanationDiv = containerElement.querySelector('.explanation-container');

        // If already showing, hide it
        if (explanationDiv && explanationDiv.style.display !== 'none') {
            explanationDiv.style.display = 'none';
            return;
        }

        // If exists but hidden, show it
        if (explanationDiv) {
            explanationDiv.style.display = 'block';
            return;
        }

        // Otherwise, fetch and display
        try {
            // Show loading state
            const loadingDiv = document.createElement('div');
            loadingDiv.className = 'explanation-container';
            loadingDiv.innerHTML = `
                <div style="padding: 20px; text-align: center; color: #00ff88;">
                    Loading explanation...
                </div>
            `;
            containerElement.appendChild(loadingDiv);

            // Fetch explanation
            const response = await window.API.getExplanation(detectionId);

            if (response.success && response.explanation) {
                // Display explanation
                loadingDiv.innerHTML = this.createExplanationCard(response.explanation);
            } else {
                loadingDiv.innerHTML = `
                    <div style="padding: 15px; color: #e74c3c; text-align: center;">
                        Explanation not available for this detection
                    </div>
                `;
            }

        } catch (error) {
            console.error('Failed to load explanation:', error);

            const errorDiv = document.createElement('div');
            errorDiv.className = 'explanation-container';
            errorDiv.innerHTML = `
                <div style="padding: 15px; color: #e74c3c; text-align: center;">
                    Failed to load explanation: ${error.message}
                </div>
            `;
            containerElement.appendChild(errorDiv);
        }
    },

    /**
     * Create compact explanation summary for inline display
     */
    createCompactSummary: function (explanation) {
        if (!explanation) return '';

        const topFeature = explanation.top_contributing_features?.[0];
        const patternCount = explanation.detected_patterns?.length || 0;

        if (!topFeature) return '';

        return `
            <div class="compact-explanation" style="
                margin-top: 8px;
                padding: 8px;
                background: rgba(0, 255, 136, 0.05);
                border-left: 3px solid #00ff88;
                font-size: 0.8rem;
                color: #bdc3c7;
            ">
                <strong style="color: #00ff88;">Top Factor:</strong> 
                ${topFeature.feature} (${topFeature.value})
                ${patternCount > 0 ? ` • ${patternCount} pattern${patternCount > 1 ? 's' : ''} detected` : ''}
            </div>
        `;
    }
};

// Initialize explanation button click handlers
document.addEventListener('click', function (e) {
    if (e.target.classList.contains('explanation-btn') && !e.target.disabled) {
        const detectionId = e.target.dataset.detectionId;
        const resultCard = e.target.closest('[data-result-card]');

        if (detectionId && resultCard) {
            window.ExplainerUI.toggleExplanation(parseInt(detectionId), resultCard);
        }
    }
});