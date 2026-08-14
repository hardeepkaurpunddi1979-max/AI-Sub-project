/**
 * AI Phishing Detector - Frontend Application
 */

const API_BASE = '/api';

// DOM Elements
const form = document.getElementById('analysisForm');
const contentInput = document.getElementById('content');
const contentTypeSelect = document.getElementById('contentType');
const senderEmailInput = document.getElementById('senderEmail');
const urlInput = document.getElementById('url');
const analyzeBtn = document.getElementById('analyzeBtn');
const clearBtn = document.getElementById('clearBtn');
const resultsSection = document.getElementById('resultsSection');
const historyList = document.getElementById('historyList');

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    loadHistory();
    setupEventListeners();
});

function setupEventListeners() {
    form.addEventListener('submit', handleSubmit);
    clearBtn.addEventListener('click', handleClear);
    document.getElementById('technicalToggle').addEventListener('click', toggleTechnical);
}

async function handleSubmit(e) {
    e.preventDefault();
    
    const content = contentInput.value.trim();
    if (!content) return;

    setLoading(true);
    hideResults();

    try {
        const payload = {
            content: content,
            content_type: contentTypeSelect.value,
        };

        if (senderEmailInput.value.trim()) {
            payload.sender_email = senderEmailInput.value.trim();
        }

        if (urlInput.value.trim()) {
            payload.url = urlInput.value.trim();
        }

        const response = await fetch(`${API_BASE}/analyze`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
        });

        if (!response.ok) {
            const error = await response.json();
            throw new Error(error.detail || 'Analysis failed');
        }

        const result = await response.json();
        displayResults(result);
        loadHistory(); // Refresh history

    } catch (error) {
        alert(`Error: ${error.message}`);
    } finally {
        setLoading(false);
    }
}

function handleClear() {
    contentInput.value = '';
    senderEmailInput.value = '';
    urlInput.value = '';
    contentTypeSelect.value = 'text';
    hideResults();
}

function setLoading(loading) {
    analyzeBtn.disabled = loading;
    analyzeBtn.querySelector('.btn-text').style.display = loading ? 'none' : 'inline';
    analyzeBtn.querySelector('.btn-loading').style.display = loading ? 'inline' : 'none';
}

function hideResults() {
    resultsSection.style.display = 'none';
}

function showResults() {
    resultsSection.style.display = 'block';
    resultsSection.scrollIntoView({ behavior: 'smooth' });
}

function displayResults(result) {
    showResults();

    // Score circle
    const scoreCircle = document.getElementById('scoreCircle');
    const scoreValue = document.getElementById('scoreValue');
    const riskLevel = document.getElementById('riskLevel');
    const classification = document.getElementById('classification');

    scoreValue.textContent = Math.round(result.risk_score);
    
    // Update styling based on risk level
    scoreCircle.className = 'score-circle';
    if (result.risk_score >= 75) {
        scoreCircle.classList.add('critical');
        riskLevel.textContent = 'CRITICAL RISK';
        riskLevel.style.color = '#dc2626';
    } else if (result.risk_score >= 50) {
        scoreCircle.classList.add('high');
        riskLevel.textContent = 'HIGH RISK';
        riskLevel.style.color = '#ef4444';
    } else if (result.risk_score >= 25) {
        scoreCircle.classList.add('medium');
        riskLevel.textContent = 'MEDIUM RISK';
        riskLevel.style.color = '#f59e0b';
    } else {
        scoreCircle.classList.add('low');
        riskLevel.textContent = 'LOW RISK';
        riskLevel.style.color = '#10b981';
    }

    classification.textContent = formatClassification(result.classification);

    // Summary
    document.getElementById('summaryText').textContent = result.summary || 'Analysis complete.';

    // Confidence
    const confidence = result.confidence || 0;
    document.getElementById('confidenceFill').style.width = `${confidence * 100}%`;
    document.getElementById('confidenceValue').textContent = `${Math.round(confidence * 100)}%`;

    // Reasons
    const reasonsList = document.getElementById('reasonsList');
    reasonsList.innerHTML = '';
    if (result.reasons && result.reasons.length > 0) {
        result.reasons.forEach(reason => {
            const item = document.createElement('div');
            item.className = `reason-item ${reason.severity}`;
            item.innerHTML = `
                <span class="reason-category">${formatCategory(reason.category)}</span>
                <span class="reason-message">${reason.message}</span>
            `;
            reasonsList.appendChild(item);
        });
    } else {
        reasonsList.innerHTML = '<p class="empty-state">No specific indicators detected</p>';
    }

    // Recommendations
    const recommendationsList = document.getElementById('recommendationsList');
    recommendationsList.innerHTML = '';
    if (result.recommendations && result.recommendations.length > 0) {
        result.recommendations.forEach(rec => {
            const li = document.createElement('li');
            li.textContent = rec;
            recommendationsList.appendChild(li);
        });
    }

    // Technical details
    if (result.technical_details) {
        const tech = result.technical_details;
        
        // URLs
        const urlsList = document.getElementById('urlsDetected');
        urlsList.innerHTML = '';
        if (tech.urls_detected && tech.urls_detected.length > 0) {
            tech.urls_detected.forEach(url => {
                const li = document.createElement('li');
                li.textContent = url;
                urlsList.appendChild(li);
            });
        } else {
            urlsList.innerHTML = '<li>No URLs detected</li>';
        }

        // Text features
        const textFeatures = document.getElementById('textFeatures');
        textFeatures.innerHTML = '';
        if (tech.text_features) {
            const features = [
                { label: 'Urgency', value: tech.text_features.urgency_score || 0 },
                { label: 'Credential Request', value: tech.text_features.credential_request_score || 0 },
                { label: 'Financial Pressure', value: tech.text_features.financial_pressure_score || 0 },
                { label: 'Impersonation', value: tech.text_features.impersonation_score || 0 },
            ];
            features.forEach(f => {
                const bar = document.createElement('div');
                bar.className = 'feature-bar';
                bar.innerHTML = `
                    <span class="feature-bar-label">${f.label}</span>
                    <div class="feature-bar-track">
                        <div class="feature-bar-fill" style="width: ${f.value * 100}%"></div>
                    </div>
                `;
                textFeatures.appendChild(bar);
            });
        }

        // Analysis details
        const detailsList = document.getElementById('analysisDetails');
        detailsList.innerHTML = '';
        const details = [
            { label: 'ML Model Available', value: tech.ml_available ? 'Yes' : 'No' },
            { label: 'Content Type', value: tech.content_type },
        ];
        if (tech.url_analysis && tech.url_analysis.url_risk_score !== undefined) {
            details.push({ label: 'URL Risk Score', value: Math.round(tech.url_analysis.url_risk_score) });
        }
        details.forEach(d => {
            const div = document.createElement('div');
            div.style.padding = '4px 0';
            div.style.fontSize = '0.9rem';
            div.innerHTML = `<strong>${d.label}:</strong> ${d.value}`;
            detailsList.appendChild(div);
        });
    }
}

function formatClassification(classification) {
    const map = {
        'likely_phishing': 'Likely Phishing',
        'suspicious': 'Suspicious',
        'likely_legitimate': 'Likely Legitimate',
    };
    return map[classification] || classification;
}

function formatCategory(category) {
    return category.replace(/_/g, ' ').replace(/\b\w/g, l => l.toUpperCase());
}

function toggleTechnical() {
    const header = document.getElementById('technicalToggle');
    const content = document.getElementById('technicalContent');
    header.classList.toggle('active');
    content.style.display = content.style.display === 'none' ? 'block' : 'none';
}

async function loadHistory() {
    try {
        const response = await fetch(`${API_BASE}/history?limit=5`);
        if (!response.ok) throw new Error('Failed to load history');
        
        const history = await response.json();
        
        if (history.length === 0) {
            historyList.innerHTML = '<p class="empty-state">No recent analyses</p>';
            return;
        }

        historyList.innerHTML = '';
        history.forEach(item => {
            const div = document.createElement('div');
            div.className = 'history-item';
            
            let scoreClass = 'low';
            if (item.risk_score >= 75) scoreClass = 'critical';
            else if (item.risk_score >= 50) scoreClass = 'high';
            else if (item.risk_score >= 25) scoreClass = 'medium';

            const date = new Date(item.created_at).toLocaleString();

            div.innerHTML = `
                <div class="history-info">
                    <span class="history-type">${item.content_type} • ${item.classification.replace('_', ' ')}</span>
                    <span class="history-date">${date}</span>
                </div>
                <span class="history-score ${scoreClass}">${Math.round(item.risk_score)}/100</span>
            `;
            
            div.addEventListener('click', () => loadHistoryDetail(item.id));
            historyList.appendChild(div);
        });
    } catch (error) {
        console.error('Failed to load history:', error);
    }
}

async function loadHistoryDetail(id) {
    try {
        const response = await fetch(`${API_BASE}/history/${id}`);
        if (!response.ok) throw new Error('Failed to load details');
        
        const detail = await response.json();
        
        // Create a result object similar to analysis response
        const result = {
            classification: detail.classification,
            risk_score: detail.risk_score,
            confidence: detail.confidence,
            summary: `Analysis from ${new Date(detail.created_at).toLocaleString()}`,
            reasons: detail.reasons,
            recommendations: detail.recommendations,
            technical_details: {
                content_type: detail.content_type,
                urls_detected: detail.detected_urls,
                ml_available: false,
            },
        };

        displayResults(result);
        showResults();
    } catch (error) {
        console.error('Failed to load history detail:', error);
    }
}
