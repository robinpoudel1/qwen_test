/**
 * SecRecon Pro - Main Popup Script
 * 
 * Handles UI interactions, tab navigation, and coordinates between
 * content scripts and background service worker for security testing.
 */

// Import test modules
import { analyzeHeaders } from './modules/headers.js';
import { analyzeCookies } from './modules/cookies.js';
import { runXSSProbe } from './modules/xss.js';
import { checkRedirects } from './modules/redirects.js';
import { testCORS } from './modules/cors.js';
import { enumeratePaths } from './modules/paths.js';
import { exportJSON, exportHTML } from './modules/reporter.js';

class SecReconPro {
    constructor() {
        this.currentTab = null;
        this.findings = [];
        this.inspectorActive = false;
        this.init();
    }

    /**
     * Initialize the popup UI and event listeners
     */
    async init() {
        try {
            // Get current tab information
            const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
            this.currentTab = tab;
            
            // Display current URL
            document.getElementById('target-url').textContent = tab?.url || 'No active tab';
            
            // Load saved findings from storage
            await this.loadFindings();
            
            // Setup event listeners
            this.setupTabNavigation();
            this.setupScanButtons();
            this.setupInspector();
            this.setupExportButtons();
            
            // Update global status
            this.updateStatus('Ready');
            
        } catch (error) {
            console.error('Initialization error:', error);
            this.updateStatus('Error initializing', true);
        }
    }

    /**
     * Setup tab navigation
     */
    setupTabNavigation() {
        const tabButtons = document.querySelectorAll('.tab-btn');
        const tabPanes = document.querySelectorAll('.tab-pane');

        tabButtons.forEach(btn => {
            btn.addEventListener('click', () => {
                const targetTab = btn.dataset.tab;

                // Remove active class from all buttons and panes
                tabButtons.forEach(b => b.classList.remove('active'));
                tabPanes.forEach(p => p.classList.remove('active'));

                // Add active class to selected button and pane
                btn.classList.add('active');
                document.getElementById(`tab-${targetTab}`).classList.add('active');
            });
        });
    }

    /**
     * Setup scan/test button event listeners
     */
    setupScanButtons() {
        // Headers scan
        document.getElementById('btn-scan-headers')?.addEventListener('click', async () => {
            await this.runTest('headers', analyzeHeaders);
        });

        // Cookies scan
        document.getElementById('btn-scan-cookies')?.addEventListener('click', async () => {
            await this.runTest('cookies', analyzeCookies);
        });

        // XSS probe
        document.getElementById('btn-run-xss')?.addEventListener('click', async () => {
            const payloadLevel = document.getElementById('xss-payload-level').value;
            await this.runTest('xss', () => runXSSProbe(this.currentTab.url, payloadLevel));
        });

        // Redirect check
        document.getElementById('btn-run-redirects')?.addEventListener('click', async () => {
            const canaryUrl = document.getElementById('redirect-canary').value;
            await this.runTest('redirects', () => checkRedirects(this.currentTab.url, canaryUrl));
        });

        // CORS test
        document.getElementById('btn-run-cors')?.addEventListener('click', async () => {
            const testOrigin = document.getElementById('cors-origin').value;
            await this.runTest('cors', () => testCORS(this.currentTab.url, testOrigin));
        });

        // Paths enumeration
        document.getElementById('btn-run-paths')?.addEventListener('click', async () => {
            const wordlistType = document.getElementById('wordlist-select').value;
            const delay = parseInt(document.getElementById('path-delay').value) || 100;
            await this.runTest('paths', () => enumeratePaths(this.currentTab.url, wordlistType, delay, 
                (progress, total) => this.updatePathsProgress(progress, total)));
        });
    }

    /**
     * Run a test module and display results
     */
    async runTest(testName, testFunction) {
        const statusEl = document.getElementById(`${testName}-status`);
        const resultsEl = document.getElementById(`${testName}-results`);

        try {
            // Update status to running
            statusEl.textContent = '⏳ Running...';
            statusEl.className = 'scan-status running';
            resultsEl.innerHTML = '<p class="loading-text">Test in progress...</p>';

            // Run the test
            const results = await testFunction();

            // Store findings
            if (results && results.findings) {
                this.findings.push(...results.findings);
                await this.saveFindings();
            }

            // Display results
            this.displayResults(resultsEl, results);

            // Update status
            const findingCount = results?.findings?.length || 0;
            statusEl.textContent = `✅ Complete (${findingCount} findings)`;
            statusEl.className = 'scan-status complete';

        } catch (error) {
            console.error(`Test ${testName} failed:`, error);
            statusEl.textContent = '❌ Error';
            statusEl.className = 'scan-status error';
            resultsEl.innerHTML = `<p class="error-text">Test failed: ${error.message}</p>`;
            this.updateStatus(`Error in ${testName}`, true);
        }
    }

    /**
     * Display test results in the UI
     */
    displayResults(container, results) {
        if (!results || !results.findings || results.findings.length === 0) {
            container.innerHTML = '<p class="info-text">No issues found. Target appears secure.</p>';
            return;
        }

        let html = '<div class="findings-list">';
        
        results.findings.forEach((finding, index) => {
            const severityClass = finding.severity.toLowerCase();
            html += `
                <div class="finding-card severity-${severityClass}">
                    <div class="finding-header">
                        <span class="severity-badge badge-${severityClass}">${finding.severity}</span>
                        <span class="finding-title">${finding.title}</span>
                    </div>
                    <div class="finding-body">
                        <p class="finding-description">${finding.description}</p>
                        ${finding.evidence ? `
                            <details class="finding-evidence">
                                <summary>Evidence</summary>
                                <pre><code>${this.escapeHtml(finding.evidence)}</code></pre>
                            </details>
                        ` : ''}
                        ${finding.recommendation ? `
                            <div class="finding-recommendation">
                                <strong>Recommendation:</strong> ${finding.recommendation}
                            </div>
                        ` : ''}
                    </div>
                </div>
            `;
        });

        html += '</div>';
        container.innerHTML = html;
    }

    /**
     * Setup network inspector
     */
    setupInspector() {
        const toggleBtn = document.getElementById('btn-toggle-inspector');
        const clearBtn = document.getElementById('btn-clear-inspector');
        const highlightCheckbox = document.getElementById('highlight-sensitive');

        toggleBtn?.addEventListener('click', async () => {
            this.inspectorActive = !this.inspectorActive;
            
            // Send message to background script to toggle monitoring
            await chrome.runtime.sendMessage({
                action: 'toggleInspector',
                enabled: this.inspectorActive,
                tabId: this.currentTab?.id
            });

            toggleBtn.textContent = this.inspectorActive ? '⏸️ Stop Monitoring' : '▶️ Start Monitoring';
            toggleBtn.className = this.inspectorActive ? 'btn-danger' : 'btn-secondary';
        });

        clearBtn?.addEventListener('click', () => {
            document.getElementById('inspector-results').innerHTML = 
                '<p class="placeholder-text">Log cleared. Waiting for traffic...</p>';
        });

        // Listen for network events from background script
        chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
            if (message.action === 'networkRequest' && this.inspectorActive) {
                this.addNetworkLog(message.data, highlightCheckbox.checked);
            }
        });
    }

    /**
     * Add a network request log entry
     */
    addNetworkLog(requestData, highlightSensitive) {
        const container = document.getElementById('inspector-results');
        
        // Remove placeholder if present
        const placeholder = container.querySelector('.placeholder-text');
        if (placeholder) placeholder.remove();

        const sensitiveKeywords = ['token', 'password', 'secret', 'key', 'auth', 'session', 'cookie'];
        const isSensitive = highlightSensitive && sensitiveKeywords.some(
            keyword => requestData.url.toLowerCase().includes(keyword) ||
                      (requestData.body && requestData.body.toLowerCase().includes(keyword))
        );

        const logEntry = document.createElement('div');
        logEntry.className = `network-log-entry ${isSensitive ? 'sensitive' : ''}`;
        
        const timestamp = new Date().toLocaleTimeString();
        logEntry.innerHTML = `
            <div class="log-meta">
                <span class="log-method">${requestData.method}</span>
                <span class="log-status">${requestData.status || 'N/A'}</span>
                <span class="log-time">${timestamp}</span>
            </div>
            <div class="log-url">${this.escapeHtml(requestData.url)}</div>
            ${requestData.responseSize ? `<div class="log-size">${requestData.responseSize} bytes</div>` : ''}
        `;

        container.insertBefore(logEntry, container.firstChild);

        // Limit log entries to prevent memory issues
        while (container.children.length > 100) {
            container.removeChild(container.lastChild);
        }
    }

    /**
     * Setup export buttons
     */
    setupExportButtons() {
        document.getElementById('btn-export-json')?.addEventListener('click', async () => {
            try {
                const json = exportJSON(this.findings, this.currentTab?.url);
                await this.downloadFile(json, 'secrecon-findings.json', 'application/json');
            } catch (error) {
                alert('Export failed: ' + error.message);
            }
        });

        document.getElementById('btn-export-html')?.addEventListener('click', async () => {
            try {
                const html = exportHTML(this.findings, this.currentTab?.url);
                await this.downloadFile(html, 'secrecon-report.html', 'text/html');
            } catch (error) {
                alert('Export failed: ' + error.message);
            }
        });

        document.getElementById('btn-clear-findings')?.addEventListener('click', async () => {
            if (confirm('Are you sure you want to clear all findings?')) {
                this.findings = [];
                await chrome.storage.local.set({ findings: [] });
                document.getElementById('summary-stats').innerHTML = '';
                alert('All findings cleared.');
            }
        });

        // Update summary when switching to report tab
        document.querySelector('[data-tab="report"]')?.addEventListener('click', () => {
            this.updateReportSummary();
        });
    }

    /**
     * Update the report summary section
     */
    updateReportSummary() {
        const statsContainer = document.getElementById('summary-stats');
        
        const severityCounts = {
            High: 0,
            Medium: 0,
            Low: 0,
            Info: 0
        };

        this.findings.forEach(finding => {
            if (severityCounts[finding.severity] !== undefined) {
                severityCounts[finding.severity]++;
            }
        });

        statsContainer.innerHTML = `
            <div class="stats-grid">
                <div class="stat-card stat-high">
                    <span class="stat-value">${severityCounts.High}</span>
                    <span class="stat-label">High Severity</span>
                </div>
                <div class="stat-card stat-medium">
                    <span class="stat-value">${severityCounts.Medium}</span>
                    <span class="stat-label">Medium Severity</span>
                </div>
                <div class="stat-card stat-low">
                    <span class="stat-value">${severityCounts.Low}</span>
                    <span class="stat-label">Low Severity</span>
                </div>
                <div class="stat-card stat-info">
                    <span class="stat-value">${severityCounts.Info}</span>
                    <span class="stat-label">Informational</span>
                </div>
            </div>
            <p class="total-findings">Total Findings: ${this.findings.length}</p>
        `;
    }

    /**
     * Save findings to storage
     */
    async saveFindings() {
        await chrome.storage.local.set({ 
            findings: this.findings,
            lastUpdated: new Date().toISOString()
        });
    }

    /**
     * Load findings from storage
     */
    async loadFindings() {
        try {
            const result = await chrome.storage.local.get(['findings']);
            this.findings = result.findings || [];
        } catch (error) {
            console.error('Failed to load findings:', error);
            this.findings = [];
        }
    }

    /**
     * Update paths enumeration progress
     */
    updatePathsProgress(progress, total) {
        const progressBar = document.getElementById('paths-progress-bar');
        const progressText = document.getElementById('paths-progress-text');
        const progressContainer = document.getElementById('paths-progress');

        if (progressContainer) progressContainer.style.display = 'block';
        
        if (progressBar) {
            const percentage = Math.round((progress / total) * 100);
            progressBar.value = percentage;
        }

        if (progressText) {
            progressText.textContent = `${progress} / ${total}`;
        }
    }

    /**
     * Download a file
     */
    async downloadFile(content, filename, mimeType) {
        const blob = new Blob([content], { type: mimeType });
        const url = URL.createObjectURL(blob);
        
        await chrome.downloads.download({
            url: url,
            filename: filename,
            saveAs: true
        });

        URL.revokeObjectURL(url);
    }

    /**
     * Update global status indicator
     */
    updateStatus(message, isError = false) {
        const statusEl = document.getElementById('global-status');
        if (statusEl) {
            statusEl.textContent = message;
            statusEl.className = `status-indicator ${isError ? 'error' : ''}`;
        }
    }

    /**
     * Escape HTML to prevent XSS in displayed content
     */
    escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
    }
}

// Initialize the application when DOM is ready
document.addEventListener('DOMContentLoaded', () => {
    window.secReconPro = new SecReconPro();
});
