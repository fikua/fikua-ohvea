// S0: Theme toggle — disabled for now (light mode only, toggle hidden
// in index.html). Auto-detection via prefers-color-scheme and the
// saved-preference read are switched off; the toggle's click handler is
// left wired up in case the button is ever unhidden again.
(() => {
    const toggle = document.getElementById('theme-toggle');
    const html = document.documentElement;
    toggle.addEventListener('click', () => {
        const next = html.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
        html.setAttribute('data-theme', next);
        localStorage.setItem('fikua-theme', next);
    });
})();

// S1-S8: Main application
(() => {
    const WALLET_URL = 'https://ohvea-wallet.fikua.com';
    // The issuer API. This portal is served from Cloudflare
    // (ohvea-issuer-portal.fikua.com) and calls the issuer cross-origin;
    // the issuer answers with CORS headers.
    const ISSUER_URL = 'https://ohvea-issuer.fikua.com';

    // S1: Helpers
    function esc(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = String(str);
        return div.innerHTML;
    }

    async function api(method, path, body) {
        const opts = { method, headers: {} };
        if (body) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const res = await fetch(ISSUER_URL + path, opts);
        if (!res.ok) {
            const err = await res.json().catch(() => ({}));
            throw new Error(err.error_description || err.error || `HTTP ${res.status}`);
        }
        if (res.status === 204) return null;
        return res.json();
    }

    function formatDate(iso) {
        if (!iso) return '-';
        try {
            const d = new Date(iso);
            return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' })
                + ' ' + d.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit' });
        } catch { return iso; }
    }

    function shortId(id) {
        return id ? id.substring(0, 8) : '-';
    }

    function formatConfigId(id) {
        if (!id) return '-';
        if (id.includes('mdoc')) return 'PID mdoc';
        if (id.includes('pid')) return 'PID sd-jwt';
        return id;
    }

    // Backend-managed claims that the form should not show
    const HIDDEN_CLAIMS = new Set(['issuing_authority', 'issuing_country']);

    // Default test data for PID, keyed by config ID prefix — this issuer
    // only issues PID (sd-jwt + mdoc); Student ID is not supported.
    const DEFAULT_DATA = {
        'urn:eudi:pid': {
            given_name: 'Max',
            family_name: 'Mustermann',
            birth_date: '1990-06-15',
        },
    };

    function getDefaults(configId) {
        for (const prefix of Object.keys(DEFAULT_DATA)) {
            if (configId.startsWith(prefix)) return DEFAULT_DATA[prefix];
        }
        return null;
    }

    // S2: Tab switching
    const tabs = document.querySelectorAll('.tab');
    const tabIssue = document.getElementById('tab-issue');
    const tabRecords = document.getElementById('tab-records');

    tabs.forEach(tab => {
        tab.addEventListener('click', () => {
            tabs.forEach(t => t.classList.remove('active'));
            tab.classList.add('active');
            const target = tab.dataset.tab;
            tabIssue.classList.toggle('hidden', target !== 'issue');
            tabRecords.classList.toggle('hidden', target !== 'records');
            if (target === 'records') loadRecords();
        });
    });

    // S3: Credential selector
    let credConfigs = {};
    let selectedConfigId = null;

    async function loadCredentialConfigs() {
        try {
            const meta = await api('GET', '/.well-known/openid-credential-issuer');
            credConfigs = meta.credential_configurations_supported || {};
            renderConfigGrid();
        } catch (err) {
            document.getElementById('config-grid').innerHTML =
                `<div class="empty-state">Failed to load configurations: ${esc(err.message)}</div>`;
        }
    }

    function renderConfigGrid() {
        const grid = document.getElementById('config-grid');
        const entries = Object.entries(credConfigs);
        if (entries.length === 0) {
            grid.innerHTML = '<div class="empty-state">No credential configurations available</div>';
            return;
        }

        grid.innerHTML = entries.map(([id, config]) => {
            const display = config.credential_metadata?.display?.[0] || {};
            const name = display.name || id;
            const desc = display.description || '';
            const format = config.format === 'mso_mdoc' ? 'mdoc' : 'sd-jwt';
            return `
                <div class="config-card" data-config-id="${esc(id)}">
                    <div class="config-card-header">
                        <span class="config-card-name">${esc(name)}</span>
                        <span class="badge badge-format">${esc(format)}</span>
                    </div>
                    ${desc ? `<span class="config-card-desc">${esc(desc)}</span>` : ''}
                    <span class="config-card-id">${esc(id)}</span>
                </div>`;
        }).join('');

        grid.querySelectorAll('.config-card').forEach(card => {
            card.addEventListener('click', () => selectConfig(card.dataset.configId));
        });
    }

    function selectConfig(configId) {
        selectedConfigId = configId;
        const config = credConfigs[configId];
        if (!config) return;

        const display = config.credential_metadata?.display?.[0] || {};
        document.getElementById('form-title').textContent = display.name || configId;
        document.getElementById('form-sub').textContent = display.description || configId;

        // Build form fields from claims
        const claims = config.credential_metadata?.claims || [];
        const fieldsEl = document.getElementById('form-fields');
        fieldsEl.innerHTML = '';

        claims.forEach(claim => {
            const path = claim.path?.[0];
            if (!path || HIDDEN_CLAIMS.has(path)) return;
            const claimDisplay = claim.display?.[0] || {};
            const label = claimDisplay.name || path;
            const isDate = path.includes('date') || path.includes('expiry');
            const inputType = isDate ? 'date' : 'text';

            fieldsEl.innerHTML += `
                <div class="form-group">
                    <label for="field-${esc(path)}">${esc(label)}</label>
                    <input type="${inputType}" id="field-${esc(path)}" name="${esc(path)}" required>
                </div>`;
        });

        // Add "Fill defaults" button if defaults exist for this config
        const defaults = getDefaults(configId);
        if (defaults) {
            const btnWrap = document.createElement('div');
            btnWrap.className = 'form-defaults-wrap';
            btnWrap.innerHTML = `<button type="button" id="btn-fill-defaults" class="btn btn-sm">Fill test data</button>`;
            fieldsEl.prepend(btnWrap);
            document.getElementById('btn-fill-defaults').addEventListener('click', () => {
                for (const [key, value] of Object.entries(defaults)) {
                    const input = document.getElementById('field-' + key);
                    if (input) input.value = value;
                }
            });
        }

        showStep('form');
    }

    // S4: Form steps
    const stepSelect = document.getElementById('step-select');
    const stepForm = document.getElementById('step-form');
    const stepResult = document.getElementById('step-result');

    function showStep(step) {
        stepSelect.classList.toggle('hidden', step !== 'select');
        stepForm.classList.toggle('hidden', step !== 'form');
        stepResult.classList.toggle('hidden', step !== 'result');
    }

    document.getElementById('btn-back-select').addEventListener('click', () => showStep('select'));
    document.getElementById('btn-issue-another').addEventListener('click', () => {
        showStep('select');
        selectedConfigId = null;
    });

    // S5: Issuance
    document.getElementById('issuance-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const form = e.target;
        const submitBtn = form.querySelector('button[type="submit"]');
        submitBtn.disabled = true;
        submitBtn.textContent = 'Issuing...';

        try {
            const formData = new FormData(form);
            const credentialData = {};
            for (const [key, value] of formData.entries()) {
                credentialData[key] = value;
            }

            const result = await api('POST', '/oid4vci/v1/issuance', {
                credential_type: selectedConfigId,
                credential_data: credentialData,
                source_type: 'admin_portal',
                source_ref: 'Manual issuance from issuer UI',
            });

            renderResult(result);
            showStep('result');
        } catch (err) {
            alert('Issuance failed: ' + err.message);
        } finally {
            submitBtn.disabled = false;
            submitBtn.innerHTML = `
                <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>
                Issue Credential`;
        }
    });

    function renderResult(data) {
        const content = document.getElementById('result-content');
        let html = '';

        // This issuer always returns the offer by reference — QR + link +
        // wallet deep link, all built from credential_offer_uri.
        const offerUri = data.credential_offer_uri;
        if (!offerUri) {
            content.innerHTML = '';
            return;
        }

        // QR: spec-compliant openid-credential-offer:// deeplink (OID4VCI §4.1)
        const qrContent = `openid-credential-offer://?credential_offer_uri=${encodeURIComponent(offerUri)}`;
        // Button: HTTPS wallet link for same-device browser flow
        const walletLink = `${WALLET_URL}/?credential_offer_uri=${encodeURIComponent(offerUri)}`;
        html += `<div class="result-qr"><canvas id="qr-canvas"></canvas></div>`;
        html += `<div class="result-uri" title="Click to copy" id="offer-uri">${esc(offerUri)}</div>`;
        html += `<div class="result-deeplink"><a href="${esc(walletLink)}" class="btn btn-accent" target="_blank">Open in Wallet</a></div>`;

        content.innerHTML = html;

        const canvas = document.getElementById('qr-canvas');
        if (canvas) generateQR(canvas, qrContent);

        const uriEl = document.getElementById('offer-uri');
        if (uriEl) {
            uriEl.addEventListener('click', () => {
                navigator.clipboard.writeText(offerUri).then(() => {
                    uriEl.style.borderColor = 'var(--success)';
                    setTimeout(() => uriEl.style.borderColor = '', 1500);
                });
            });
        }
    }

    // S6: Records table
    let recordsState = { page: 1, size: 20, sort: 'created_at', order: 'desc' };

    async function loadRecords() {
        const { page, size, sort, order } = recordsState;
        const body = document.getElementById('records-body');
        body.innerHTML = '<tr><td colspan="7" class="empty-state">Loading...</td></tr>';

        try {
            const data = await api('GET', `/oid4vci/v1/issuance?page=${page}&size=${size}&sort=${sort}&order=${order}`);
            renderRecords(data);
        } catch (err) {
            body.innerHTML = `<tr><td colspan="7" class="empty-state">Error: ${esc(err.message)}</td></tr>`;
        }
    }

    function renderRecords(data) {
        const records = data.records || [];
        const total = data.total || 0;
        const body = document.getElementById('records-body');

        if (records.length === 0) {
            body.innerHTML = '<tr><td colspan="7" class="empty-state">No issuance records</td></tr>';
        } else {
            body.innerHTML = records.map(r => `
                <tr data-record='${esc(JSON.stringify(r))}'>
                    <td class="cell-id">${esc(shortId(r.id))}</td>
                    <td>${esc(r.subject_name || '-')}</td>
                    <td class="cell-type"><span class="badge badge-format">${esc(formatConfigId(r.credential_type))}</span></td>
                    <td><span class="badge badge-${esc(r.status || 'pending')}">${esc(r.status || 'pending')}</span></td>
                    <td>${r.credential_status ? `<span class="badge badge-${esc(r.credential_status)}">${esc(r.credential_status)}</span>` : '-'}</td>
                    <td>${esc(formatDate(r.created_at))}</td>
                    <td>${r.credential_status === 'valid' ? `<button type="button" class="btn btn-sm btn-danger btn-revoke" data-id="${esc(r.id)}">Revoke</button>` : ''}</td>
                </tr>`).join('');

            body.querySelectorAll('tr').forEach(row => {
                row.addEventListener('click', () => {
                    try {
                        const record = JSON.parse(row.dataset.record);
                        showRecordDetail(record);
                    } catch {}
                });
            });

            body.querySelectorAll('.btn-revoke').forEach(btn => {
                btn.addEventListener('click', async (e) => {
                    e.stopPropagation();
                    if (!confirm('Revoke this credential? This cannot be undone.')) return;
                    btn.disabled = true;
                    try {
                        await api('POST', `/oid4vci/v1/issuance/${btn.dataset.id}/revoke`);
                        loadRecords();
                    } catch (err) {
                        alert('Revoke failed: ' + err.message);
                        btn.disabled = false;
                    }
                });
            });
        }

        // Pagination
        const totalPages = Math.ceil(total / recordsState.size) || 1;
        document.getElementById('page-info').textContent = `Page ${recordsState.page} of ${totalPages}`;
        document.getElementById('btn-prev').disabled = recordsState.page <= 1;
        document.getElementById('btn-next').disabled = recordsState.page >= totalPages;
    }

    document.getElementById('btn-prev').addEventListener('click', () => {
        if (recordsState.page > 1) { recordsState.page--; loadRecords(); }
    });
    document.getElementById('btn-next').addEventListener('click', () => {
        recordsState.page++;
        loadRecords();
    });

    // Sorting
    document.querySelectorAll('.table th.sortable').forEach(th => {
        th.addEventListener('click', () => {
            const field = th.dataset.sort;
            if (recordsState.sort === field) {
                recordsState.order = recordsState.order === 'desc' ? 'asc' : 'desc';
            } else {
                recordsState.sort = field;
                recordsState.order = 'desc';
            }
            recordsState.page = 1;

            // Update active sort visual
            document.querySelectorAll('.table th.sortable').forEach(h => {
                h.classList.remove('active-sort');
                const arrow = h.querySelector('.sort-arrow');
                if (arrow) arrow.remove();
            });
            th.classList.add('active-sort');
            const arrow = document.createElement('span');
            arrow.className = 'sort-arrow';
            arrow.innerHTML = recordsState.order === 'desc' ? '&#9660;' : '&#9650;';
            th.appendChild(arrow);

            loadRecords();
        });
    });

    // S7: Record detail
    const dialog = document.getElementById('record-dialog');
    document.getElementById('btn-close-dialog').addEventListener('click', () => dialog.close());
    dialog.addEventListener('click', (e) => {
        if (e.target === dialog) dialog.close();
    });

    function showRecordDetail(record) {
        const content = document.getElementById('dialog-content');

        let html = '';
        html += dialogRow('ID', record.id);
        html += dialogRow('Type', record.credential_type);
        html += dialogRowHtml('Status', `<span class="badge badge-${esc(record.status)}">${esc(record.status)}</span>`);
        if (record.credential_status) {
            html += dialogRowHtml('Credential', `<span class="badge badge-${esc(record.credential_status)}">${esc(record.credential_status)}</span>`);
        }
        html += dialogRow('Subject', record.subject_name || '-');
        html += dialogRow('Source Type', record.source_type || '-');
        html += dialogRow('Source Ref', record.source_ref || '-');
        html += dialogRow('Created', formatDate(record.created_at));
        html += dialogRow('Updated', formatDate(record.updated_at));

        // Credential data
        if (record.credential_data) {
            let data;
            try { data = typeof record.credential_data === 'string' ? JSON.parse(record.credential_data) : record.credential_data; } catch { data = null; }
            if (data && typeof data === 'object') {
                html += '<div class="dialog-section">Credential Data</div>';
                for (const [key, value] of Object.entries(data)) {
                    html += dialogRow(key, String(value));
                }
            }
        }

        content.innerHTML = html;
        dialog.showModal();
    }

    function dialogRow(label, value) {
        return `<div class="dialog-row"><span class="dialog-label">${esc(label)}</span><span class="dialog-value">${esc(value)}</span></div>`;
    }

    function dialogRowHtml(label, html) {
        return `<div class="dialog-row"><span class="dialog-label">${esc(label)}</span><span class="dialog-value">${html}</span></div>`;
    }

    // S8: QR Code generator
    function generateQR(canvas, text) {
        if (window.qrcode) {
            renderQR(canvas, text);
            return;
        }
        const script = document.createElement('script');
        script.src = 'https://cdn.jsdelivr.net/npm/qrcode-generator@1.4.4/qrcode.min.js';
        script.onload = () => renderQR(canvas, text);
        script.onerror = () => {
            const ctx = canvas.getContext('2d');
            canvas.width = 200;
            canvas.height = 200;
            ctx.fillStyle = '#f1f5f9';
            ctx.fillRect(0, 0, 200, 200);
            ctx.fillStyle = '#64748b';
            ctx.font = '12px sans-serif';
            ctx.textAlign = 'center';
            ctx.fillText('QR unavailable', 100, 105);
        };
        document.head.appendChild(script);
    }

    function renderQR(canvas, text) {
        try {
            const qr = qrcode(0, 'M');
            qr.addData(text);
            qr.make();
            const modules = qr.getModuleCount();
            const cellSize = Math.max(4, Math.floor(240 / modules));
            const margin = cellSize * 4; // ISO 18004 quiet zone: 4 modules
            const size = modules * cellSize + margin * 2;
            canvas.width = size;
            canvas.height = size;
            const ctx = canvas.getContext('2d');
            ctx.fillStyle = '#ffffff';
            ctx.fillRect(0, 0, size, size);
            ctx.fillStyle = '#000000';
            for (let row = 0; row < modules; row++) {
                for (let col = 0; col < modules; col++) {
                    if (qr.isDark(row, col)) {
                        ctx.fillRect(margin + col * cellSize, margin + row * cellSize, cellSize, cellSize);
                    }
                }
            }
        } catch {
            canvas.width = 200;
            canvas.height = 200;
            const ctx = canvas.getContext('2d');
            ctx.fillStyle = '#f1f5f9';
            ctx.fillRect(0, 0, 200, 200);
            ctx.fillStyle = '#64748b';
            ctx.font = '12px sans-serif';
            ctx.textAlign = 'center';
            ctx.fillText('QR generation failed', 100, 105);
        }
    }

    // S9: Init
    loadCredentialConfigs();
})();
