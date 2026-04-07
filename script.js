/**
 * TraceX — Frontend Logic
 * All API calls go to the local Node.js proxy (/api/vt/*).
 * No CORS issues, no third-party proxy, no API key in the browser.
 */
document.addEventListener('DOMContentLoaded', () => {

    let currentReportData = null;

    /* ─────────────────────────────────────────────────────────────
       API BASE — all calls go through the local Node proxy
    ───────────────────────────────────────────────────────────── */
    const API = (window.location.protocol === 'file:' || (window.location.port && window.location.port !== '3000')) 
        ? 'http://localhost:3000/api/vt' 
        : '/api/vt';

    /* ─────────────────────────────────────────────────────────────
       URL-SAFE BASE64  (VirusTotal URL ID format)
       btoa alone breaks on ":" and "/" inside URLs
    ───────────────────────────────────────────────────────────── */
    function vtUrlId(url) {
        const b64 = btoa(unescape(encodeURIComponent(url)));
        return b64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
    }

    /* ─────────────────────────────────────────────────────────────
       SCANNER TABS (FILE / URL / SEARCH)
    ───────────────────────────────────────────────────────────── */
    const scannerCard = document.querySelector('.scanner-card');
    const mainTabBtns = scannerCard.querySelectorAll('.tab-btn[data-tab]');
    const tabContents = scannerCard.querySelectorAll('.tab-content');

    mainTabBtns.forEach(btn => {
        btn.addEventListener('click', () => {
            mainTabBtns.forEach(b => b.classList.remove('active'));
            tabContents.forEach(c => c.classList.remove('active'));
            btn.classList.add('active');
            const el = document.getElementById(`tab-${btn.dataset.tab}`);
            if (el) el.classList.add('active');
        });
    });

    /* ─────────────────────────────────────────────────────────────
       RESULT TABS (DETECTION / DETAILS / BEHAVIOR)
       Wired once — never re-added on subsequent scans
    ───────────────────────────────────────────────────────────── */
    const resultsCard = document.getElementById('results-card');
    const resTabs     = resultsCard.querySelectorAll('.results-tab-btn');
    const resPanels   = resultsCard.querySelectorAll('.result-panel');

    resTabs.forEach(btn => {
        btn.addEventListener('click', () => {
            resTabs.forEach(b  => b.classList.remove('active'));
            resPanels.forEach(p => p.classList.remove('active'));
            btn.classList.add('active');
            const panel = document.getElementById(btn.dataset.panel);
            if (panel) panel.classList.add('active');
        });
    });

    /* ─────────────────────────────────────────────────────────────
       NEW SCAN
    ───────────────────────────────────────────────────────────── */
    document.getElementById('new-scan-btn').addEventListener('click', () => {
        resultsCard.style.display = 'none';
        scannerCard.style.display = 'block';
        document.getElementById('url-input').value    = '';
        document.getElementById('search-input').value = '';
        document.getElementById('ai-voice-btn').style.display = 'none';
        currentReportData = null;
        if (window.speechSynthesis) window.speechSynthesis.cancel();
        // unlockSpeech();
    });

    document.getElementById('ai-voice-btn').addEventListener('click', () => {
        if (currentReportData) {
            unlockSpeech();
            announceReport(currentReportData.type, currentReportData.risk, currentReportData.results);
        }
    });

    /* ══════════════════════════════════════════════════════════════
       FILE UPLOAD & SCAN
    ══════════════════════════════════════════════════════════════ */
    const dropZone  = document.getElementById('drop-zone');
    const fileInput = document.getElementById('file-input');

    dropZone.addEventListener('click', () => { unlockSpeech(); fileInput.click(); });
    dropZone.addEventListener('dragover',  e => { e.preventDefault(); dropZone.classList.add('dragover'); });
    dropZone.addEventListener('dragleave', e => { e.preventDefault(); dropZone.classList.remove('dragover'); });
    dropZone.addEventListener('drop', e => {
        e.preventDefault(); dropZone.classList.remove('dragover');
        unlockSpeech();
        if (e.dataTransfer.files.length > 0) handleFile(e.dataTransfer.files[0]);
    });
    fileInput.addEventListener('change', e => {
        unlockSpeech();
        if (e.target.files.length > 0) handleFile(e.target.files[0]);
    });

    async function handleFile(file) {
        const h3      = dropZone.querySelector('h3');
        const icon    = dropZone.querySelector('.drop-icon i');
        const origTxt = h3.innerText;
        const origIco = icon.className;

        setDropZone(h3, icon, `⬆ Uploading ${file.name}…`);

        try {
            /* 1 — Upload to VT */
            const formData = new FormData();
            formData.append('file', file);

            const upRes = await fetch(`${API}/files`, {
                method: 'POST',
                body: formData      // multipart handled by proxy transparently
            });
            const upJson = await requireOk(upRes, 'File upload');
            const analysisId = upJson?.data?.id;
            if (!analysisId) throw new Error('VirusTotal did not return an analysis ID after upload.');

            setDropZone(h3, icon, '🔍 Analyzing… this may take up to 60 s');

            /* 2 — Poll until complete (Wait 20s between polls to avoid VT 4 req/min limit) */
            const report = await pollAnalysis(analysisId, 6, 20000);

            showFileResults(file.name, report.data.attributes);
        } catch (err) {
            showError(err.message);
        } finally {
            h3.innerText   = origTxt;
            icon.className = origIco;
            dropZone.style.pointerEvents = 'auto';
            fileInput.value = '';
        }
    }

    function setDropZone(h3, icon, msg) {
        h3.innerText = msg;
        icon.className = 'fa-solid fa-circle-notch fa-spin';
        dropZone.style.pointerEvents = 'none';
    }

    /* ══════════════════════════════════════════════════════════════
       URL SCAN
    ══════════════════════════════════════════════════════════════ */
    document.getElementById('scan-url-btn').addEventListener('click', () => { unlockSpeech(); scanUrl(); });
    document.getElementById('url-input').addEventListener('keydown', e => {
        if (e.key === 'Enter') { unlockSpeech(); scanUrl(); }
    });

    async function scanUrl() {
        const urlValue = document.getElementById('url-input').value.trim();
        if (!urlValue) { showToast('Please enter a URL.', 'warning'); return; }

        const btn      = document.getElementById('scan-url-btn');
        const origHtml = btn.innerHTML;
        setBtn(btn, 'Scanning…');

        try {
            /* 1 — Submit URL */
            const subRes = await fetch(`${API}/urls`, {
                method: 'POST',
                headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
                body: `url=${encodeURIComponent(urlValue)}`
            });
            const subJson = await requireOk(subRes, 'URL submission');
            const analysisId = subJson?.data?.id;
            if (!analysisId) throw new Error('VirusTotal did not return an analysis ID.');

            /* 2 — Poll (Wait 15s between polls to avoid VT 4 req/min limit) */
            const report = await pollAnalysis(analysisId, 6, 15000);
            const analysis = report.data.attributes;

            /* 3 — Fetch full URL report for Details + Behavior */
            let detailAttr = null;
            try {
                const urlId   = vtUrlId(urlValue);
                const detRes  = await fetch(`${API}/urls/${urlId}`);
                if (detRes.ok) {
                    const detJson = await detRes.json();
                    detailAttr    = detJson?.data?.attributes ?? null;
                }
            } catch (_) { /* details are optional */ }

            showUrlResults(urlValue, analysis, detailAttr);
        } catch (err) {
            showError(err.message);
        } finally {
            resetBtn(btn, origHtml);
        }
    }

    /* ══════════════════════════════════════════════════════════════
       SEARCH (IP / domain / hash)
    ══════════════════════════════════════════════════════════════ */
    document.getElementById('search-btn').addEventListener('click', () => { unlockSpeech(); searchQuery(); });
    document.getElementById('search-input').addEventListener('keydown', e => {
        if (e.key === 'Enter') { unlockSpeech(); searchQuery(); }
    });

    async function searchQuery() {
        const query = document.getElementById('search-input').value.trim();
        if (!query) { showToast('Please enter an IP, domain, or hash.', 'warning'); return; }

        const btn      = document.getElementById('search-btn');
        const origHtml = btn.innerHTML;
        setBtn(btn, 'Searching…');

        try {
            const endpoint = detectEndpoint(query);
            const res  = await fetch(`${API}/${endpoint}`);
            const json = await requireOk(res, 'Search lookup');
            if (json?.error) throw new Error(json.error.message);
            showSearchResults(query, json.data);
        } catch (err) {
            showError(err.message);
        } finally {
            resetBtn(btn, origHtml);
        }
    }

    function detectEndpoint(q) {
        if (/^(\d{1,3}\.){3}\d{1,3}$/.test(q))   return `ip_addresses/${q}`;
        if (/^[a-fA-F0-9]{32}$/.test(q))           return `files/${q}`; // MD5
        if (/^[a-fA-F0-9]{40}$/.test(q))           return `files/${q}`; // SHA-1
        if (/^[a-fA-F0-9]{64}$/.test(q))           return `files/${q}`; // SHA-256
        if (/^(?!https?:\/\/)[a-zA-Z0-9]([a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z]{2,})+$/.test(q))
            return `domains/${q}`;
        throw new Error('Unrecognised format — enter an IP, domain, MD5, SHA-1 or SHA-256 hash.');
    }

    /* ─────────────────────────────────────────────────────────────
       POLL HELPER
    ───────────────────────────────────────────────────────────── */
    async function pollAnalysis(id, maxTry, interval) {
        for (let i = 0; i < maxTry; i++) {
            await sleep(interval);
            const res  = await fetch(`${API}/analyses/${id}`);
            if (!res.ok) {
                if (res.status === 429) throw new Error('VirusTotal API Rate Limit reached (4 req/min). Please wait a minute and try again.');
                continue;
            }
            const json = await res.json();
            const status = json?.data?.attributes?.status;
            if (status === 'completed') return json;
            // 'queued' or 'in-progress' → keep waiting
        }
        throw new Error('Analysis timed out — the file is still queueing. VT engines are busy or rate limits reached.');
    }

    /* ─────────────────────────────────────────────────────────────
       REQUIRE OK HELPER — converts non-2xx into thrown errors
    ───────────────────────────────────────────────────────────── */
    async function requireOk(res, context) {
        const json = await res.json().catch(() => null);
        if (!res.ok) {
            const msg = json?.error?.message || `HTTP ${res.status}`;
            throw new Error(`${context} failed: ${msg}`);
        }
        return json;
    }

    /* ══════════════════════════════════════════════════════════════
       RESULTS — URL
    ══════════════════════════════════════════════════════════════ */
    function showUrlResults(url, analysis, detailAttr) {
        const stats   = analysis.stats   || {};
        const results = analysis.results || {};
        const risk    = calcRisk(stats);

        updateHeader(url, risk, 'Web URL', '');
        renderDetection(results, stats);
        renderDetails(detailAttr, 'url', url, analysis);
        renderBehavior(detailAttr, results, 'url');
        showResultsCard();
        currentReportData = { type: 'Web URL', risk, results };
        document.getElementById('ai-voice-btn').style.display = 'inline-flex';
    }

    /* ══════════════════════════════════════════════════════════════
       RESULTS — FILE
    ══════════════════════════════════════════════════════════════ */
    function showFileResults(filename, analysis) {
        const stats   = analysis.stats   || {};
        const results = analysis.results || {};
        const meta    = analysis.meta?.file_info || {};

        const risk = calcRisk(stats);

        updateHeader(
            filename, risk,
            meta.size ? formatBytes(meta.size) : 'Unknown size',
            meta.sha256 ? meta.sha256.slice(0, 16) + '…' : ''
        );
        renderDetection(results, stats);
        renderDetails(null, 'file', filename, analysis);
        renderBehavior(null, results, 'file');
        showResultsCard();
        currentReportData = { type: 'File', risk, results };
        document.getElementById('ai-voice-btn').style.display = 'inline-flex';
    }

    /* ══════════════════════════════════════════════════════════════
       RESULTS — SEARCH
    ══════════════════════════════════════════════════════════════ */
    function showSearchResults(query, data) {
        const attr    = data?.attributes || {};
        const stats   = attr.last_analysis_stats   || {};
        const results = attr.last_analysis_results || {};
        const risk    = calcRisk(stats);

        updateHeader(query, risk, data.type || 'Resource', '');
        renderDetection(results, stats);
        renderDetails(attr, data.type, query, attr);
        renderBehavior(attr, results, data.type);
        showResultsCard();
        currentReportData = { type: data.type || 'Resource', risk, results };
        document.getElementById('ai-voice-btn').style.display = 'inline-flex';
    }

    /* ─────────────────────────────────────────────────────────────
       RISK CALCULATOR
    ───────────────────────────────────────────────────────────── */
    function calcRisk(stats, overrideTotal, overrideScore) {
        const mal  = stats.malicious  || 0;
        const sus  = stats.suspicious || 0;
        const und  = stats.undetected || 0;
        const har  = stats.harmless   || 0;
        const total     = overrideTotal ?? (mal + sus + und + har);
        const riskScore = overrideScore  ?? (total > 0 ? Math.round(((mal + sus) / total) * 100) : 0);

        let statusClass, statusMsg, iconClass, circleColor;
        if (mal > 0) {
            statusClass = 'status-danger';
            statusMsg   = `${mal} security ${pl(mal,'vendor')} flagged this as malicious`;
            iconClass   = 'fa-skull-crossbones';
            circleColor = '#ef4444';
        } else if (sus > 0) {
            statusClass = 'status-warning';
            statusMsg   = `${sus} security ${pl(sus,'vendor')} flagged this as suspicious`;
            iconClass   = 'fa-triangle-exclamation';
            circleColor = '#f59e0b';
        } else {
            statusClass = 'status-safe';
            statusMsg   = 'No security vendors flagged this as malicious';
            iconClass   = 'fa-shield-check';
            circleColor = '#10b981';
        }
        return { mal, sus, und, har, total, riskScore, statusClass, statusMsg, iconClass, circleColor };
    }

    function pl(n, word) { return n === 1 ? word : word + 's'; }

    /* ─────────────────────────────────────────────────────────────
       UPDATE HEADER (score circle + status bar)
    ───────────────────────────────────────────────────────────── */
    function updateHeader(name, risk, sizeLabel, idSnippet) {
        const circle    = document.getElementById('score-circle');
        const scoreText = document.getElementById('score-text');

        // Animate circle
        circle.setAttribute('stroke-dasharray', '0, 100');
        circle.style.stroke = risk.circleColor;
        setTimeout(() => {
            circle.setAttribute('stroke-dasharray', `${risk.riskScore}, 100`);
        }, 60);

        // Count-up
        scoreText.textContent = '0';
        if (risk.riskScore > 0) {
            let cur = 0, step = Math.max(1, Math.ceil(risk.riskScore / 30));
            const t = setInterval(() => {
                cur = Math.min(cur + step, risk.riskScore);
                scoreText.textContent = cur;
                if (cur >= risk.riskScore) clearInterval(t);
            }, 30);
        }

        document.querySelector('.score-label').textContent = 'Risk Score';

        document.getElementById('status-bar').className  = `status-bar ${risk.statusClass}`;
        document.getElementById('status-icon').className = `fa-solid ${risk.iconClass}`;
        document.getElementById('status-text').textContent = risk.statusMsg;
        document.getElementById('target-name').textContent = name;
        document.getElementById('target-size').textContent = sizeLabel;
        document.getElementById('target-id').textContent   = idSnippet;
        document.getElementById('target-date').textContent = new Date().toLocaleTimeString();
    }

    /* ─────────────────────────────────────────────────────────────
       SHOW RESULTS CARD — reset to Detection tab
    ───────────────────────────────────────────────────────────── */
    function showResultsCard() {
        scannerCard.style.display = 'none';
        resultsCard.style.display = 'block';
        resTabs.forEach(b  => b.classList.remove('active'));
        resPanels.forEach(p => p.classList.remove('active'));
        resTabs[0]?.classList.add('active');
        resPanels[0]?.classList.add('active');
    }

    /* ══════════════════════════════════════════════════════════════
       DETECTION TAB
    ══════════════════════════════════════════════════════════════ */
    function renderDetection(results, stats) {
        const container = document.getElementById('detection-content');
        if (!container) return;

        const engines = Object.entries(results || {});

        if (engines.length === 0) {
            container.innerHTML = noData('No engine detection data returned for this target.');
            return;
        }

        const mal = stats.malicious  || 0;
        const sus = stats.suspicious || 0;
        const und = stats.undetected || 0;
        const har = stats.harmless   || 0;
        const tot = mal + sus + und + har;
        const timeout = stats.timeout || 0;

        // Sort: malicious → suspicious → harmless → undetected
        const order = { malicious: 0, suspicious: 1, harmless: 2, undetected: 3 };
        engines.sort(([, a], [, b]) =>
            (order[a.category] ?? 9) - (order[b.category] ?? 9));

        container.innerHTML = `
            <div class="detection-stats-row">
                <div class="det-stat det-stat-danger">
                    <span class="det-num">${mal}</span><span>Malicious</span>
                </div>
                <div class="det-stat det-stat-warning">
                    <span class="det-num">${sus}</span><span>Suspicious</span>
                </div>
                <div class="det-stat det-stat-safe">
                    <span class="det-num">${har}</span><span>Harmless</span>
                </div>
                <div class="det-stat det-stat-neutral">
                    <span class="det-num">${und}</span><span>Undetected</span>
                </div>
                <div class="det-stat det-stat-total">
                    <span class="det-num">${tot}</span><span>Total Engines</span>
                </div>
                ${timeout ? `<div class="det-stat det-stat-neutral"><span class="det-num">${timeout}</span><span>Timeout</span></div>` : ''}
            </div>

            <div class="det-progress-wrap">
                <div class="det-progress-bar">
                    <div class="det-seg seg-danger"   style="width:${pct(mal,tot)}%"  title="${mal} malicious"></div>
                    <div class="det-seg seg-warning"  style="width:${pct(sus,tot)}%"  title="${sus} suspicious"></div>
                    <div class="det-seg seg-safe"     style="width:${pct(har,tot)}%"  title="${har} harmless"></div>
                    <div class="det-seg seg-neutral"  style="width:${pct(und,tot)}%"  title="${und} undetected"></div>
                </div>
                <span class="det-pct-label">${mal + sus > 0 ? Math.round((mal+sus)/tot*100) + '% threat rate' : '✓ All clear'}</span>
            </div>

            <div class="engine-table-wrap">
                <table class="engine-table">
                    <thead>
                        <tr>
                            <th>Security Engine</th>
                            <th>Threat / Result</th>
                            <th>Category</th>
                            <th>Method</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${engines.map(([engine, d]) => {
                            const cat    = d.category || 'undetected';
                            const result = escHtml(d.result || '—');
                            const method = escHtml(d.method || '—');
                            const tdCls  = cat === 'malicious' ? 'text-danger'
                                         : cat === 'suspicious' ? 'text-warning' : 'text-secondary';
                            const badge  = cat === 'malicious'  ? `<span class="badge badge-danger">malicious</span>`
                                         : cat === 'suspicious' ? `<span class="badge badge-warning">suspicious</span>`
                                         : cat === 'harmless'   ? `<span class="badge badge-safe">harmless</span>`
                                         :                         `<span class="badge badge-neutral">undetected</span>`;
                            return `<tr>
                                <td class="engine-name">${escHtml(engine)}</td>
                                <td class="${tdCls} result-cell">${result}</td>
                                <td>${badge}</td>
                                <td class="text-secondary method-cell">${method}</td>
                            </tr>`;
                        }).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    function pct(val, total) { return total > 0 ? Math.round(val / total * 100) : 0; }

    /* ══════════════════════════════════════════════════════════════
       DETAILS TAB
    ══════════════════════════════════════════════════════════════ */
    function renderDetails(attr, type, query, analysis) {
        const container = document.getElementById('details-content');
        if (!container) return;

        const rows = [];

        if (type === 'url') {
            if (attr) {
                push(rows, 'Submitted URL',          escHtml(query));
                push(rows, 'Final URL',              attr.url ? escHtml(attr.url) : null);
                push(rows, 'Page Title',             attr.title ? escHtml(attr.title) : null);
                push(rows, 'Last Final URL',         attr.last_final_url ? escHtml(attr.last_final_url) : null);
                if (attr.categories && Object.keys(attr.categories).length)
                    push(rows, 'URL Categories',
                        Object.entries(attr.categories)
                            .map(([k, v]) => `<span class="badge badge-neutral">${escHtml(v)}</span> <small class="text-secondary">(${escHtml(k)})</small>`)
                            .join('  '));
                if (attr.reputation !== undefined)
                    push(rows, 'Reputation Score', repBadge(attr.reputation));
                if (attr.total_votes)
                    push(rows, 'Community Votes',
                        `<span class="badge badge-safe">👍 ${attr.total_votes.harmless} Harmless</span>  <span class="badge badge-danger">💀 ${attr.total_votes.malicious} Malicious</span>`);
                if (attr.last_analysis_date)
                    push(rows, 'Last Scanned', new Date(attr.last_analysis_date * 1000).toLocaleString());
                if (attr.first_submission_date)
                    push(rows, 'First Submitted', new Date(attr.first_submission_date * 1000).toLocaleString());
                if (attr.times_submitted)
                    push(rows, 'Times Submitted', attr.times_submitted);
                if (attr.html_meta?.description?.length)
                    push(rows, 'Page Description', escHtml(attr.html_meta.description.join(' ')));
                if (attr.html_meta?.generator?.length)
                    push(rows, 'CMS / Generator', escHtml(attr.html_meta.generator.join(', ')));
                if (attr.redirection_chain?.length > 1)
                    push(rows, 'Redirection Chain',
                        attr.redirection_chain.map(escHtml).join(' <span class="arrow">→</span> '));
                if (attr.outgoing_links?.length)
                    push(rows, 'Outgoing Links',
                        attr.outgoing_links.slice(0, 10).map(escHtml).join('<br>') +
                        (attr.outgoing_links.length > 10 ? `<br><small class="text-secondary">…+${attr.outgoing_links.length - 10} more</small>` : ''));
                if (attr.trackers && Object.keys(attr.trackers).length)
                    push(rows, 'Trackers Found',
                        Object.keys(attr.trackers).map(escHtml).join(', '));
            } else {
                // Only analysis object (no full URL report)
                push(rows, 'Submitted URL', escHtml(query));
                if (analysis?.date)
                    push(rows, 'Scan Date', new Date(analysis.date * 1000).toLocaleString());
            }

        } else if (type === 'file') {
            const meta = analysis?.meta?.file_info || {};
            push(rows, 'SHA-256',       meta.sha256);
            push(rows, 'SHA-1',         meta.sha1);
            push(rows, 'MD5',           meta.md5);
            push(rows, 'File Size',     meta.size ? formatBytes(meta.size) : null);
            push(rows, 'File Type',     meta.type_description || meta.type_tag);
            push(rows, 'Magic',         meta.magic);
            if (analysis?.date)
                push(rows, 'Scan Date', new Date(analysis.date * 1000).toLocaleString());

        } else {
            // domain / IP / hash lookup via search
            if (attr) {
                push(rows, 'Country',      attr.country);
                push(rows, 'Continent',    attr.continent);
                push(rows, 'ASN',          attr.asn);
                push(rows, 'AS Owner',     attr.as_owner);
                push(rows, 'Network',      attr.network);
                push(rows, 'Registrar',    attr.registrar);
                push(rows, 'JARM Hash',    attr.jarm);
                if (attr.reputation !== undefined)
                    push(rows, 'Reputation Score', repBadge(attr.reputation));
                if (attr.total_votes)
                    push(rows, 'Community Votes',
                        `<span class="badge badge-safe">👍 ${attr.total_votes.harmless}</span>  <span class="badge badge-danger">💀 ${attr.total_votes.malicious}</span>`);
                if (attr.creation_date)
                    push(rows, 'Domain Created', new Date(attr.creation_date * 1000).toLocaleDateString());
                if (attr.last_update_date)
                    push(rows, 'Domain Updated', new Date(attr.last_update_date * 1000).toLocaleDateString());
                if (attr.last_analysis_date)
                    push(rows, 'Last Scanned', new Date(attr.last_analysis_date * 1000).toLocaleString());
                if (attr.tags?.length)
                    push(rows, 'Tags', attr.tags.map(t => `<span class="badge badge-neutral">${escHtml(t)}</span>`).join(' '));
                if (attr.categories && Object.keys(attr.categories).length)
                    push(rows, 'Web Categories', Object.values(attr.categories).map(v => `<span class="badge badge-neutral">${escHtml(v)}</span>`).join(' '));
                if (attr.whois)
                    push(rows, 'WHOIS', `<pre class="whois-pre">${escHtml(attr.whois.substring(0, 800))}</pre>`);
            }
        }

        if (rows.length === 0) {
            container.innerHTML = noData('No detail data returned by VirusTotal for this target.');
            return;
        }

        container.innerHTML = `
            <div class="details-table-wrap">
                <table class="details-table">
                    <tbody>
                        ${rows.map(([k, v]) =>
                            `<tr><td class="detail-key">${k}</td><td class="detail-val">${v}</td></tr>`
                        ).join('')}
                    </tbody>
                </table>
            </div>`;
    }

    function push(rows, key, val) {
        if (val !== null && val !== undefined && val !== '') rows.push([key, val]);
    }

    function repBadge(rep) {
        const cls = rep < 0 ? 'badge badge-danger' : rep > 0 ? 'badge badge-safe' : 'badge badge-neutral';
        return `<span class="${cls}">${rep}</span> <small class="text-secondary">(out of ±100)</small>`;
    }

    /* ══════════════════════════════════════════════════════════════
       BEHAVIOR TAB
    ══════════════════════════════════════════════════════════════ */
    function renderBehavior(attr, results, type) {
        const container = document.getElementById('behavior-content');
        if (!container) return;

        const cards = [];

        // ── URL-specific signals ──────────────────────────────────
        if (type === 'url' && attr) {
            if (attr.categories && Object.keys(attr.categories).length) {
                cards.push({
                    icon: 'fa-tag', color: 'var(--accent)', severity: 'info',
                    title: 'URL Category Classification',
                    desc: 'This URL is classified by vendor engines as: <strong>' +
                          Object.values(attr.categories).map(escHtml).join(', ') + '</strong>'
                });
            }
            if (attr.redirection_chain?.length > 1) {
                cards.push({
                    icon: 'fa-right-left', color: '#f59e0b', severity: 'warning',
                    title: `Multi-Hop Redirection (${attr.redirection_chain.length} hops)`,
                    desc: 'The URL passes through multiple redirects before reaching its destination:<br>' +
                          attr.redirection_chain.map(escHtml).join(' → ')
                });
            }
            if (attr.trackers && Object.keys(attr.trackers).length) {
                cards.push({
                    icon: 'fa-eye', color: '#f59e0b', severity: 'warning',
                    title: `${Object.keys(attr.trackers).length} Tracking Scripts Detected`,
                    desc: 'Page embeds the following trackers: <strong>' +
                          Object.keys(attr.trackers).map(escHtml).join(', ') + '</strong>'
                });
            }
            if (attr.outgoing_links?.length) {
                cards.push({
                    icon: 'fa-arrow-up-right-from-square', color: 'var(--text-secondary)', severity: 'info',
                    title: `${attr.outgoing_links.length} Outgoing External Links`,
                    desc: attr.outgoing_links.slice(0, 5).map(escHtml).join(', ') +
                          (attr.outgoing_links.length > 5 ? ` …+${attr.outgoing_links.length - 5} more` : '')
                });
            }
        }

        // ── Engine-based threat signals ───────────────────────────
        const malEng = Object.entries(results || {})
            .filter(([, d]) => d.category === 'malicious');
        if (malEng.length) {
            cards.push({
                icon: 'fa-bug', color: 'var(--danger)', severity: 'danger',
                title: `Detected Malicious by ${malEng.length} Engine${malEng.length > 1 ? 's' : ''}`,
                desc: malEng.slice(0, 10).map(([e]) => escHtml(e)).join(', ') +
                      (malEng.length > 10 ? ` +${malEng.length - 10} more` : '')
            });
        }

        const susEng = Object.entries(results || {})
            .filter(([, d]) => d.category === 'suspicious');
        if (susEng.length) {
            cards.push({
                icon: 'fa-circle-exclamation', color: '#f59e0b', severity: 'warning',
                title: `Flagged Suspicious by ${susEng.length} Engine${susEng.length > 1 ? 's' : ''}`,
                desc: susEng.slice(0, 10).map(([e]) => escHtml(e)).join(', ') +
                      (susEng.length > 10 ? ` +${susEng.length - 10} more` : '')
            });
        }

        // ── Unique threat names ───────────────────────────────────
        const threatNames = [...new Set(
            Object.values(results || {})
                .filter(d => d.result && d.category !== 'undetected' && d.category !== 'harmless')
                .map(d => d.result)
        )];
        if (threatNames.length) {
            cards.push({
                icon: 'fa-skull', color: 'var(--danger)', severity: 'danger',
                title: `${threatNames.length} Unique Threat Name${threatNames.length > 1 ? 's' : ''} Identified`,
                desc: threatNames.slice(0, 15).map(escHtml).join(', ') +
                      (threatNames.length > 15 ? ` …+${threatNames.length - 15} more` : '')
            });
        }

        if (cards.length === 0) {
            container.innerHTML = `
                <div class="behavior-safe">
                    <i class="fa-solid fa-shield-check"></i>
                    <h4>No Suspicious Behaviors Detected</h4>
                    <p>This target shows no suspicious behaviors, threat names, or indicators of compromise across all available analysis engines.</p>
                </div>`;
            return;
        }

        container.innerHTML = `<div class="behavior-list">${
            cards.map(c => `
                <div class="behavior-card bh-${c.severity}">
                    <i class="fa-solid ${c.icon}" style="color:${c.color}"></i>
                    <div class="behavior-text">
                        <h4>${c.title}</h4>
                        <p>${c.desc}</p>
                    </div>
                </div>`).join('')
        }</div>`;
    }

    /* ══════════════════════════════════════════════════════════════
       ERROR STATE
    ══════════════════════════════════════════════════════════════ */
    function showError(msg) {
        scannerCard.style.display = 'none';
        resultsCard.style.display = 'block';

        document.getElementById('status-bar').className  = 'status-bar status-danger';
        document.getElementById('status-icon').className = 'fa-solid fa-circle-xmark';
        document.getElementById('status-text').textContent = `Error: ${msg}`;
        document.getElementById('target-name').textContent  = 'Scan Failed';
        document.getElementById('target-size').textContent  = '';
        document.getElementById('target-id').textContent    = '';
        document.getElementById('target-date').textContent  = '';

        const c = document.getElementById('score-circle');
        c.setAttribute('stroke-dasharray', '0, 100');
        c.style.stroke = '#ef4444';
        document.getElementById('score-text').textContent = '!';

        const errHtml = `
            <div class="error-msg">
                <i class="fa-solid fa-circle-xmark"></i>
                <div>
                    <strong>Scan Error</strong>
                    <p>${escHtml(msg)}</p>
                    <p class="error-hint">Make sure the Node.js server is running (<code>node server.js</code>) and accessible at http://localhost:3000. Check the browser console (F12) for more detail.</p>
                </div>
            </div>`;
        ['detection-content', 'details-content', 'behavior-content'].forEach(id => {
            const el = document.getElementById(id);
            if (el) el.innerHTML = errHtml;
        });

        showResultsCard();
        document.getElementById('ai-voice-btn').style.display = 'none';
        currentReportData = null;
    }

    /* ────────────────────────────────────────────────────────────
       TOAST
    ───────────────────────────────────────────────────────────── */
    function showToast(msg, type = 'info') {
        let toast = document.getElementById('vt-toast');
        if (!toast) {
            toast = document.createElement('div');
            toast.id = 'vt-toast';
            document.body.appendChild(toast);
        }
        toast.textContent = msg;
        toast.className   = `toast-notify toast-${type} show`;
        clearTimeout(toast._tid);
        toast._tid = setTimeout(() => toast.classList.remove('show'), 3500);
    }

    /* ────────────────────────────────────────────────────────────
       BUTTON HELPERS
    ───────────────────────────────────────────────────────────── */
    function setBtn(btn, label) {
        btn.innerHTML = `<i class="fa-solid fa-circle-notch fa-spin"></i> ${label}`;
        btn.disabled  = true;
    }
    function resetBtn(btn, html) {
        btn.innerHTML = html;
        btn.disabled  = false;
    }

    /* ────────────────────────────────────────────────────────────
       UTILITY HELPERS
    ───────────────────────────────────────────────────────────── */
    function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

    function formatBytes(b) {
        if (!b) return 'Unknown';
        if (b < 1024)    return b + ' B';
        if (b < 1048576) return (b / 1024).toFixed(1) + ' KB';
        return (b / 1048576).toFixed(2) + ' MB';
    }

    function escHtml(s) {
        if (s === null || s === undefined) return '';
        return String(s)
            .replace(/&/g, '&amp;').replace(/</g, '&lt;')
            .replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function noData(msg) {
        return `<p class="no-data-msg"><i class="fa-solid fa-circle-info"></i> ${msg}</p>`;
    }

    /* ────────────────────────────────────────────────────────────
       AI VOICE ANNOUNCER (Web Speech API)
    ───────────────────────────────────────────────────────────── */
    function announceReport(type, risk, results = {}) {
        if (!window.speechSynthesis) return;

        // Cancel any ongoing speech
        window.speechSynthesis.cancel();

        let message = `Scan complete for ${type}. `;
        
        let threatNames = [];
        if (results) {
            threatNames = [...new Set(
                Object.values(results)
                    .filter(d => d.result && d.category !== 'undetected' && d.category !== 'harmless')
                    .map(d => d.result)
            )];
        }
        
        if (risk.mal > 0) {
            message += `Warning. Critical problem detected. ${risk.mal} security engines flagged this as malicious. `;
            if (threatNames.length > 0) {
                const cleanThreats = threatNames.slice(0, 3).map(t => t.replace(/[^a-zA-Z0-9 ]/g, ' '));
                message += `Identified threats include: ${cleanThreats.join(', ')}. `;
            }
            message += `Please do not interact with this ${type}!`;
        } else if (risk.sus > 0) {
            message += `Caution. Anomalies detected. ${risk.sus} engines flagged this as suspicious. `;
            if (threatNames.length > 0) {
                const cleanThreats = threatNames.slice(0, 2).map(t => t.replace(/[^a-zA-Z0-9 ]/g, ' '));
                message += `Potential issues include: ${cleanThreats.join(', ')}. `;
            }
            message += `Proceed with extreme caution.`;
        } else {
            message += `No immediate problems detected. All security engines report this ${type} as safe.`;
        }

        const utterance = new SpeechSynthesisUtterance(message);
        
        let voices = window.speechSynthesis.getVoices();
        if (voices.length > 0) {
            const preferredVoice = voices.find(v => v.name.includes('Zira') || v.name.includes('Google UK English Female') || v.name.includes('Samantha') || v.name.includes('Hazel') || v.name.includes('Rishi')) || voices[0];
            utterance.voice = preferredVoice;
        }

        utterance.pitch = 0.9;
        utterance.rate = 1.05;
        utterance.volume = 1;

        // Force browser to realize we are speaking
        window.speechSynthesis.speak(utterance);
    }

    // Helper to bypass browser restrictions on Audio/Speech. Must be triggered during an actual user click!
    function unlockSpeech() {
        if (window.speechSynthesis) {
            const silent = new SpeechSynthesisUtterance('');
            silent.volume = 0;
            // Many browsers block speech unless called on a trusting user-event loop
            window.speechSynthesis.speak(silent);
        }
    }

    // Load voices proactively for browsers that need it
    if (window.speechSynthesis) {
        window.speechSynthesis.onvoiceschanged = () => {
             window.speechSynthesis.getVoices();
        };
    }
});
