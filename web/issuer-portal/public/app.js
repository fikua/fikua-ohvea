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
    // the issuer answers with CORS headers. The issuer is also this
    // portal's backend: it signs the operator in (realm ohvea) and keeps
    // the session in an HttpOnly cookie that fetch sends with
    // credentials: 'include'. This page never sees a token.
    const ISSUER_URL = 'https://ohvea-issuer.fikua.com';

    // S1: Helpers
    function esc(str) {
        if (!str) return '';
        const div = document.createElement('div');
        div.textContent = String(str);
        return div.innerHTML;
    }

    async function api(method, path, body) {
        const opts = { method, headers: {}, credentials: 'include' };
        if (body) {
            opts.headers['Content-Type'] = 'application/json';
            opts.body = JSON.stringify(body);
        }
        const res = await fetch(ISSUER_URL + path, opts);
        if (res.status === 401) {
            showSignIn();
            throw new Error('Your session has ended. Sign in again.');
        }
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

    // Test data for the "Fill test data" button, by scheme id and field id.
    // Fictitious persons made only for these tests: never put real personal
    // data here. Every required field of each scheme has a value.
    const TEST_DATA = {
        'urn:eudi:pid:1': {
            given_name: 'Erika',
            family_name: 'Mustermann',
            birth_date: '1984-01-26',
            'birth_place.country': 'DE',
            'birth_place.locality': 'Berlin',
            nationality: 'DE',
        },
        'urn:fikua:padro:barcelona:1': {
            given_name: 'Laia',
            family_name: 'Puig Serra',
            birth_date: '1992-03-14',
            nationality: 'ES',
            document_type: 'DNI',
            document_number: '00000000T',
            resident_street: 'Carrer de Prova, 1',
            resident_municipality: 'Barcelona',
            resident_district: 'Eixample',
            resident_postal_code: '08001',
            registration_date: '2020-09-01',
        },
    };

    // The scheme of a credential configuration: the mdoc one has a suffix.
    function schemeOf(configId) {
        return configId.replace(/\.mdoc$/, '');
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

        // One card per credential: the offer has all its formats (one scope).
        const formatsOf = scope => entries.filter(([, c]) => c.scope === scope)
            .map(([, c]) => c.format === 'mso_mdoc' ? 'mdoc' : 'sd-jwt');
        const first = entries.filter(([, config], i) => entries.findIndex(([, c]) => c.scope === config.scope) === i);
        grid.innerHTML = first.map(([id, config]) => {
            const display = config.credential_metadata?.display?.[0] || {};
            const name = display.name || id;
            const desc = display.description || '';
            return `
                <div class="config-card" data-config-id="${esc(id)}">
                    <div class="config-card-header">
                        <span class="config-card-name">${esc(name)}</span>
                        ${formatsOf(config.scope).map(f => `<span class="badge badge-format">${esc(f)}</span>`).join(' ')}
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

        const fieldsEl = document.getElementById('form-fields');
        fieldsEl.replaceChildren(el('div', { class: 'spinner-wrap' }, el('div', { class: 'spinner' })));
        showStep('form');

        // The fields come from the issuer: the subject's data of this
        // scheme. The issuer adds its own claims (authority, country, dates).
        api('GET', '/oid4vci/v1/issuance/fields?credential_type=' + encodeURIComponent(configId))
            .then(data => renderFields(fieldsEl, data.fields || [], TEST_DATA[schemeOf(configId)]))
            .catch(err => fieldsEl.replaceChildren(el('div', { class: 'empty-state' }, 'Failed to load the fields: ' + err.message)));
    }

    // el builds an element; text goes in as textContent, never as HTML.
    // Children may be nested arrays (a place field gives one label and one
    // input per part): every level is flattened.
    function el(tag, attrs, ...children) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(attrs || {})) {
            if (v === true) node.setAttribute(k, '');
            else if (v !== false && v !== undefined && v !== null) node.setAttribute(k, v);
        }
        for (const c of children.flat(Infinity)) {
            if (c !== null && c !== undefined && c !== '') node.append(c instanceof Node ? c : document.createTextNode(String(c)));
        }
        return node;
    }

    const PLACE_PARTS = [['country', 'Country (2-letter code)'], ['region', 'Region'], ['locality', 'Municipality']];

    function fieldInput(field) {
        const common = { id: 'field-' + field.id, name: field.id, required: field.required };
        if (field.enum && field.enum.length) {
            return el('select', common, el('option', { value: '' }, '—'), field.enum.map(v => el('option', { value: v }, v)));
        }
        switch (field.type) {
            case 'date': return el('input', { ...common, type: 'date' });
            case 'integer': return el('input', { ...common, type: 'number', step: '1' });
            case 'country': return el('input', { ...common, type: 'text', maxlength: '2', placeholder: 'ES' });
            case 'countries': return el('input', { ...common, type: 'text', placeholder: 'ES, FR' });
            default: return el('input', { ...common, type: 'text', maxlength: '150' });
        }
    }

    // fieldGroup draws one field: a label and its input, or a fieldset with
    // one input per part for a place.
    function fieldGroup(field) {
        const label = field.label;
        if (field.type === 'place') {
            return el('fieldset', { class: 'form-group' },
                el('legend', {}, label),
                PLACE_PARTS.map(([part, partLabel]) => {
                    const name = field.id + '.' + part;
                    return [el('label', { for: 'field-' + name }, partLabel),
                        el('input', { id: 'field-' + name, name, type: 'text', maxlength: part === 'country' ? '2' : '150' })];
                }));
        }
        return el('div', { class: 'form-group' }, el('label', { for: 'field-' + field.id }, label), fieldInput(field));
    }

    // renderFields draws the required fields, then the optional ones in a
    // folded block: a credential needs only the required ones, and the
    // optional ones are there to test relying parties that ask for them.
    function renderFields(container, fields, testData) {
        const groups = fields.filter(f => f.required).map(fieldGroup);
        const optional = fields.filter(f => !f.required);
        let folded = null;
        if (optional.length) {
            folded = el('details', { class: 'optional-fields' },
                el('summary', {}, `Optional data (${optional.length})`),
                el('div', { class: 'optional-fields-body' }, optional.map(fieldGroup)));
        }
        const children = [];
        if (testData) {
            const button = el('button', { type: 'button', class: 'btn btn-sm' }, 'Fill test data');
            button.addEventListener('click', () => {
                for (const [name, value] of Object.entries(testData)) {
                    const input = document.getElementById('field-' + name);
                    if (!input) continue;
                    input.value = value;
                    // A filled optional field must be seen.
                    const block = input.closest('details');
                    if (block) block.open = true;
                }
            });
            children.push(el('div', { class: 'form-defaults-wrap' }, button));
        }
        container.replaceChildren(...children, ...groups, ...(folded ? [folded] : []));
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
            // Text values by input name; the issuer checks and types them.
            const formData = new FormData(form);
            const credentialData = {};
            for (const [key, value] of formData.entries()) {
                if (String(value).trim() !== '') credentialData[key] = String(value);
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

        // QR: the scheme of the EUDI wallets (ETSI TS 119 472-3, GEN-REQ-4.1-06),
        // or the one of OpenID4VCI for a wallet that does not know it.
        const qrContent = scheme => `${scheme}://?credential_offer_uri=${encodeURIComponent(offerUri)}`;
        // Button: HTTPS wallet link for same-device browser flow
        const walletLink = `${WALLET_URL}/?credential_offer_uri=${encodeURIComponent(offerUri)}`;
        html += `<div class="result-qr"><canvas id="qr-canvas"></canvas></div>`;
        html += `<div class="result-deeplink"><button type="button" class="btn btn-sm" id="btn-other-qr">Code for a wallet that is not EUDI</button></div>`;
        html += `<div class="result-uri" title="Click to copy" id="offer-uri">${esc(offerUri)}</div>`;
        html += `<div class="result-deeplink"><a href="${esc(walletLink)}" class="btn btn-accent" target="_blank">Open in Wallet</a></div>`;

        if (data.activation_code) {
            html += `<div class="result-code"><p>Activation code. Give it to the person after you check their identity, and not in the same message as the offer. It is not shown again.</p><p><strong id="activation-code">${esc(data.activation_code)}</strong></p></div>`;
        }

        content.innerHTML = html;

        const canvas = document.getElementById('qr-canvas');
        generateQR(canvas, qrContent('eu-eaa-offer'));
        let other = false;
        document.getElementById('btn-other-qr').addEventListener('click', (e) => {
            other = !other;
            e.target.textContent = other ? 'Code for an EUDI wallet' : 'Code for a wallet that is not EUDI';
            generateQR(canvas, qrContent(other ? 'openid-credential-offer' : 'eu-eaa-offer'));
        });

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
    // S9: Operator session
    const LOGIN_ERRORS = {
        not_operator: 'Your account is not an issuer operator.',
        login_refused: 'The sign-in was cancelled.',
        login_expired: 'The sign-in took too long. Try again.',
        login_failed: 'The sign-in failed. Try again.',
    };

    function showSignIn(reason) {
        document.getElementById('app').classList.add('hidden');
        document.getElementById('operator-name').classList.add('hidden');
        document.getElementById('btn-logout').classList.add('hidden');
        const error = document.getElementById('signin-error');
        error.textContent = LOGIN_ERRORS[reason] || '';
        error.classList.toggle('hidden', !LOGIN_ERRORS[reason]);
        document.getElementById('signin').classList.remove('hidden');
    }

    function showApp(name) {
        document.getElementById('signin').classList.add('hidden');
        const user = document.getElementById('operator-name');
        user.textContent = name || '';
        user.classList.toggle('hidden', !name);
        document.getElementById('btn-logout').classList.remove('hidden');
        document.getElementById('app').classList.remove('hidden');
        loadCredentialConfigs();
    }

    document.getElementById('btn-login').addEventListener('click', () => {
        window.location.href = ISSUER_URL + '/operator/login';
    });

    document.getElementById('btn-logout').addEventListener('click', async () => {
        try {
            const res = await fetch(ISSUER_URL + '/operator/logout', { method: 'POST', credentials: 'include' });
            const body = await res.json().catch(() => ({}));
            if (body.logout_url) {
                window.location.href = body.logout_url;
                return;
            }
        } catch (_) { /* the issuer is unreachable: show the sign-in page */ }
        showSignIn();
    });

    (async () => {
        const params = new URLSearchParams(window.location.search);
        const loginError = params.get('login_error');
        if (loginError) {
            history.replaceState(null, '', window.location.pathname);
            showSignIn(loginError);
            return;
        }
        try {
            const res = await fetch(ISSUER_URL + '/operator/session', { credentials: 'include' });
            if (res.ok) {
                const body = await res.json();
                showApp(body.name);
                return;
            }
        } catch (_) { /* no session */ }
        showSignIn();
    })();
})();
