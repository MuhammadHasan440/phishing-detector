// DOM Elements
const urlInput = document.getElementById('urlInput');
const checkButton = document.getElementById('checkButton');
const loadingSection = document.getElementById('loadingSection');
const resultsSection = document.getElementById('resultsSection');
const historyList = document.getElementById('historyList');
const themeSwitch = document.getElementById('themeSwitch');
const themeIcon = document.getElementById('themeIcon');
const newScanBtn = document.getElementById('newScanBtn');
const shareResultBtn = document.getElementById('shareResultBtn');
const copyReportBtn = document.getElementById('copyReportBtn');
const clearHistoryBtn = document.getElementById('clearHistory');

// State
let currentResult = null;
let scanHistory = JSON.parse(localStorage.getItem('scanHistory') || '[]');

// Initialize
document.addEventListener('DOMContentLoaded', () => {
    initializeTheme();
    displayHistory();
    setupEventListeners();
    checkAPIStatus();
});

// Theme Management
function initializeTheme() {
    const savedTheme = localStorage.getItem('theme') || 'light';
    document.documentElement.setAttribute('data-theme', savedTheme);
    themeSwitch.checked = savedTheme === 'dark';
    updateThemeIcon(savedTheme);
}

function toggleTheme() {
    const currentTheme = document.documentElement.getAttribute('data-theme');
    const newTheme = currentTheme === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', newTheme);
    localStorage.setItem('theme', newTheme);
    updateThemeIcon(newTheme);
}

function updateThemeIcon(theme) {
    themeIcon.className = theme === 'dark' ? 'fas fa-sun' : 'fas fa-moon';
}

// API Status Check
async function checkAPIStatus() {
    try {
        const response = await fetch('/api-status');
        const data = await response.json();
        updateAPIIndicators(data.apis);
    } catch (error) {
        console.error('Failed to check API status:', error);
    }
}

function updateAPIIndicators(apis) {
    const vtBadge = document.getElementById('vtBadge');
    const gsbBadge = document.getElementById('gsbBadge');
    const whoisBadge = document.getElementById('whoisBadge');
    
    if (vtBadge && apis.virusTotal) {
        const dot = vtBadge.querySelector('.api-dot');
        dot.className = `api-dot ${apis.virusTotal.configured ? 'connected' : 'error'}`;
    }
    
    if (gsbBadge && apis.googleSafeBrowsing) {
        const dot = gsbBadge.querySelector('.api-dot');
        dot.className = `api-dot ${apis.googleSafeBrowsing.configured ? 'connected' : 'error'}`;
    }
    
    if (whoisBadge && apis.whois) {
        const dot = whoisBadge.querySelector('.api-dot');
        dot.className = `api-dot ${apis.whois.configured ? 'connected' : 'error'}`;
    }
}

// Event Listeners
function setupEventListeners() {
    checkButton.addEventListener('click', handleCheck);
    urlInput.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleCheck();
    });
    themeSwitch.addEventListener('change', toggleTheme);
    newScanBtn.addEventListener('click', resetScan);
    shareResultBtn.addEventListener('click', shareResults);
    copyReportBtn.addEventListener('click', copyReport);
    clearHistoryBtn.addEventListener('click', clearHistory);
    
    document.querySelectorAll('.example-btn').forEach(btn => {
        btn.addEventListener('click', () => {
            urlInput.value = btn.dataset.url;
            handleCheck();
        });
    });
}

// Main Check Function
async function handleCheck() {
    const url = urlInput.value.trim();
    
    if (!url) {
        showNotification('Please enter a URL to check', 'error');
        return;
    }
    
    showLoading();
    
    try {
        await simulateAnalysisSteps();
        
        const response = await fetch('/check', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ url })
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.error || 'Analysis failed');
        }
        
        currentResult = data;
        displayResults(data);
        addToHistory(data);
        
        // Show notification based on result
        if (data.riskScore >= 70) {
            showNotification('🚨 HIGH RISK! This appears to be a phishing site!', 'error');
        } else if (data.riskScore >= 40) {
            showNotification('⚠️ Suspicious website detected. Exercise caution.', 'warning');
        } else {
            showNotification('✅ Website appears safe to visit', 'success');
        }
        
        // Refresh API status
        checkAPIStatus();
        
    } catch (error) {
        showNotification(error.message || 'Analysis failed. Please try again.', 'error');
        hideLoading();
    }
}

// Simulate Analysis Steps
async function simulateAnalysisSteps() {
    const steps = [
        document.getElementById('step1'),
        document.getElementById('step2'),
        document.getElementById('step3'),
        document.getElementById('step4')
    ];
    
    for (let i = 0; i < steps.length; i++) {
        await new Promise(resolve => setTimeout(resolve, 1000));
        if (steps[i]) {
            const icon = steps[i].querySelector('i');
            icon.className = 'fas fa-check-circle';
            icon.style.color = 'var(--safe)';
        }
        if (i < steps.length - 1 && steps[i + 1]) {
            const nextIcon = steps[i + 1].querySelector('i');
            nextIcon.className = 'fas fa-spinner fa-spin';
        }
    }
}

// Display Results
function displayResults(data) {
    const meterFill = document.getElementById('meterFill');
    const meterScore = document.getElementById('meterScore');
    const resultBadge = document.getElementById('resultBadge');
    const resultText = document.getElementById('resultText');
    const resultDetails = document.getElementById('resultDetails');
    
    // Animate meter
    meterFill.style.width = '0%';
    setTimeout(() => {
        meterFill.style.width = `${data.riskScore}%`;
        meterScore.textContent = `${data.riskScore}%`;
        
        // Color the meter based on score
        if (data.riskScore >= 70) {
            meterFill.style.background = 'var(--phishing)';
        } else if (data.riskScore >= 40) {
            meterFill.style.background = 'var(--suspicious)';
        } else {
            meterFill.style.background = 'var(--safe)';
        }
    }, 100);
    
    // Update result badge
    resultBadge.className = `result-badge ${data.result.toLowerCase()}`;
    
    let badgeIcon;
    switch(data.result) {
        case 'Safe': badgeIcon = 'fa-check-circle'; break;
        case 'Suspicious': badgeIcon = 'fa-exclamation-triangle'; break;
        case 'Phishing': badgeIcon = 'fa-times-circle'; break;
        default: badgeIcon = 'fa-question-circle';
    }
    resultBadge.querySelector('i').className = `fas ${badgeIcon}`;
    resultText.textContent = data.result;
    resultDetails.textContent = data.resultDetails || '';
    
    // Update quick stats
    document.getElementById('securityScore').textContent = `${data.riskScore}/100`;
    document.getElementById('domainName').textContent = data.domain || 'N/A';
    document.getElementById('analysisTime').textContent = data.analysisTime || 'N/A';
    
    // Count APIs used
    let apisUsedCount = 0;
    if (data.apisUsed) {
        if (data.apisUsed.virusTotal) apisUsedCount++;
        if (data.apisUsed.googleSafeBrowsing) apisUsedCount++;
        if (data.apisUsed.whois) apisUsedCount++;
    }
    document.getElementById('apisUsed').textContent = `${apisUsedCount}/3 APIs`;
    
    // Display detailed analysis
    const analysisItems = document.getElementById('analysisItems');
    analysisItems.innerHTML = '';
    
    if (data.analysisDetails) {
        // Rule-based analysis
        if (data.analysisDetails.rules && data.analysisDetails.rules.length > 0) {
            data.analysisDetails.rules.forEach(detail => {
                addAnalysisItem(analysisItems, detail.message || detail, detail.type || 'info');
            });
        } else {
            addAnalysisItem(analysisItems, '✅ No suspicious patterns detected in URL structure', 'success');
        }
        
        // VirusTotal results
        if (data.analysisDetails.virusTotal) {
            const type = data.analysisDetails.virusTotal.includes('CRITICAL') ? 'danger' : 
                        data.analysisDetails.virusTotal.includes('WARNING') ? 'warning' : 
                        data.analysisDetails.virusTotal.includes('Clean') ? 'success' : 'info';
            addAnalysisItem(analysisItems, data.analysisDetails.virusTotal, type);
        }
        
        // Google Safe Browsing results
        if (data.analysisDetails.googleSafeBrowsing) {
            const type = data.analysisDetails.googleSafeBrowsing.includes('🚨') ? 'danger' :
                        data.analysisDetails.googleSafeBrowsing.includes('✅') ? 'success' : 'info';
            addAnalysisItem(analysisItems, data.analysisDetails.googleSafeBrowsing, type);
        }
        
        // Domain age
        if (data.analysisDetails.domainAge) {
            const type = data.analysisDetails.domainAge.includes('⚠️') ? 'warning' :
                        data.analysisDetails.domainAge.includes('✅') ? 'success' : 'info';
            addAnalysisItem(analysisItems, data.analysisDetails.domainAge, type);
        }
        
        // VirusTotal stats
        if (data.analysisDetails.virusTotalStats) {
            const stats = data.analysisDetails.virusTotalStats;
            addAnalysisItem(analysisItems, 
                `📊 VirusTotal Stats: ${stats.malicious} malicious, ${stats.suspicious} suspicious, ${stats.harmless} clean, ${stats.undetected} undetected (${stats.totalVendors} total vendors)`,
                'info'
            );
        }
        
        // Domain info
        if (data.analysisDetails.domainInfo) {
            const info = data.analysisDetails.domainInfo;
            if (info.registrar) {
                addAnalysisItem(analysisItems, `🏢 Registrar: ${info.registrar}`, 'info');
            }
        }
    }
    
    hideLoading();
    resultsSection.classList.remove('hidden');
    resultsSection.classList.add('fade-in');
    resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
}

function addAnalysisItem(container, text, type) {
    const item = document.createElement('div');
    item.className = `analysis-item ${type}`;
    
    let icon;
    switch(type) {
        case 'danger': icon = 'fa-times-circle'; break;
        case 'warning': icon = 'fa-exclamation-triangle'; break;
        case 'success': icon = 'fa-check-circle'; break;
        default: icon = 'fa-info-circle';
    }
    
    item.innerHTML = `
        <i class="fas ${icon}"></i>
        <span>${text}</span>
    `;
    container.appendChild(item);
}

// History Management
function addToHistory(data) {
    const historyEntry = {
        url: data.url,
        domain: data.domain,
        riskScore: data.riskScore,
        result: data.result,
        timestamp: data.timestamp
    };
    
    scanHistory.unshift(historyEntry);
    if (scanHistory.length > 10) {
        scanHistory = scanHistory.slice(0, 10);
    }
    
    localStorage.setItem('scanHistory', JSON.stringify(scanHistory));
    displayHistory();
}

function displayHistory() {
    if (!historyList) return;
    
    if (scanHistory.length === 0) {
        historyList.innerHTML = '<p class="no-history">No recent scans - Start by checking a URL above</p>';
        return;
    }
    
    historyList.innerHTML = scanHistory.map(entry => `
        <div class="history-item" onclick="loadHistoryItem('${entry.url}')">
            <span class="history-url" title="${entry.url}">${entry.domain || entry.url}</span>
            <span class="history-score ${entry.result.toLowerCase()}">
                ${entry.riskScore}% - ${entry.result}
            </span>
        </div>
    `).join('');
}

function loadHistoryItem(url) {
    urlInput.value = url;
    handleCheck();
}

function clearHistory() {
    if (confirm('Clear all scan history?')) {
        scanHistory = [];
        localStorage.removeItem('scanHistory');
        displayHistory();
        showNotification('History cleared', 'success');
    }
}

// UI Helpers
function showLoading() {
    loadingSection.classList.remove('hidden');
    resultsSection.classList.add('hidden');
    checkButton.disabled = true;
    
    // Reset steps
    ['step1', 'step2', 'step3', 'step4'].forEach((stepId, index) => {
        const step = document.getElementById(stepId);
        if (step) {
            const icon = step.querySelector('i');
            icon.className = index === 0 ? 'fas fa-spinner fa-spin' : 'fas fa-circle';
            icon.style.color = '';
        }
    });
}

function hideLoading() {
    loadingSection.classList.add('hidden');
    checkButton.disabled = false;
}

function resetScan() {
    resultsSection.classList.add('hidden');
    urlInput.value = '';
    urlInput.focus();
    currentResult = null;
    
    ['step1', 'step2', 'step3', 'step4'].forEach((stepId, index) => {
        const step = document.getElementById(stepId);
        if (step) {
            const icon = step.querySelector('i');
            icon.className = index === 0 ? 'fas fa-check-circle' : 'fas fa-circle';
            icon.style.color = '';
        }
    });
}

function shareResults() {
    if (!currentResult) return;
    
    const shareText = `🛡️ Phishing Detection Results:
URL: ${currentResult.url}
Risk Score: ${currentResult.riskScore}/100
Result: ${currentResult.result}
${currentResult.resultDetails}
Analysis Time: ${currentResult.analysisTime}`;
    
    if (navigator.share) {
        navigator.share({
            title: 'Phishing Detection Results',
            text: shareText
        }).catch(() => {});
    } else {
        copyToClipboard(shareText);
    }
}

function copyReport() {
    if (!currentResult) return;
    
    let report = `PHISHING DETECTION REPORT\n`;
    report += `${'='.repeat(50)}\n`;
    report += `URL: ${currentResult.url}\n`;
    report += `Domain: ${currentResult.domain}\n`;
    report += `Risk Score: ${currentResult.riskScore}/100\n`;
    report += `Result: ${currentResult.result}\n`;
    report += `Analysis Time: ${currentResult.analysisTime}\n`;
    report += `${'='.repeat(50)}\n\n`;
    report += `DETAILED ANALYSIS:\n`;
    
    if (currentResult.analysisDetails) {
        if (currentResult.analysisDetails.rules) {
            report += `\nURL Structure Analysis:\n`;
            currentResult.analysisDetails.rules.forEach(detail => {
                report += `  • ${detail.message || detail}\n`;
            });
        }
        report += `\n${currentResult.analysisDetails.virusTotal}\n`;
        report += `${currentResult.analysisDetails.googleSafeBrowsing}\n`;
        report += `${currentResult.analysisDetails.domainAge}\n`;
    }
    
    copyToClipboard(report);
}

function copyToClipboard(text) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(text)
            .then(() => showNotification('✅ Copied to clipboard!', 'success'))
            .catch(() => showNotification('Failed to copy', 'error'));
    }
}

// Notifications
function showNotification(message, type) {
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    notification.textContent = message;
    
    notification.style.cssText = `
        position: fixed;
        top: 20px;
        right: 20px;
        padding: 15px 24px;
        border-radius: 10px;
        color: white;
        font-weight: 500;
        z-index: 1000;
        max-width: 400px;
        animation: slideIn 0.3s ease-in-out;
        box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        ${type === 'success' ? 'background: var(--safe);' : ''}
        ${type === 'error' ? 'background: var(--phishing);' : ''}
        ${type === 'warning' ? 'background: var(--suspicious);' : ''}
    `;
    
    document.body.appendChild(notification);
    
    setTimeout(() => {
        notification.style.animation = 'slideOut 0.3s ease-in-out';
        setTimeout(() => notification.remove(), 300);
    }, 4000);
}

// Add animation styles
const style = document.createElement('style');
style.textContent = `
    @keyframes slideIn {
        from { transform: translateX(100%); opacity: 0; }
        to { transform: translateX(0); opacity: 1; }
    }
    @keyframes slideOut {
        from { transform: translateX(0); opacity: 1; }
        to { transform: translateX(100%); opacity: 0; }
    }
`;
document.head.appendChild(style);