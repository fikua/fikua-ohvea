// The demo portal: a catalogue of EUDI Wallet use cases. Each case's
// sign-in runs in the demo backend (services/demo, ohvea-demo-api.fikua.com),
// which keeps the session in an HttpOnly cookie of its own host; this page
// calls it with credentials: 'include' and never sees a token.
(() => {
    const API_URL = 'https://ohvea-demo-api.fikua.com';
    const LANGS = ['ca', 'es', 'en'];
    const LANG_KEY = 'ohvea-demo-lang';
    const TEXTS = window.OHVEA_I18N;

    // The use cases, in order. "live" ones have a backend case of the same id.
    const CASES = [
        { id: 'pid-access', live: true, claims: ['given_name', 'family_name', 'birthdate'] },
        { id: 'consent-signing', live: false },
        { id: 'scim-onboarding', live: false },
    ];

    // --- Language: the one of the link (?lang=), else the saved choice, else
    // the browser's, else English.
    function initialLang() {
        const url = new URL(location.href);
        const asked = url.searchParams.get('lang');
        if (LANGS.includes(asked)) {
            localStorage.setItem(LANG_KEY, asked);
            url.searchParams.delete('lang'); // else a reload would undo the selector
            history.replaceState(null, '', url);
            return asked;
        }
        const saved = localStorage.getItem(LANG_KEY);
        if (LANGS.includes(saved)) return saved;
        for (const tag of navigator.languages || [navigator.language]) {
            const base = String(tag).toLowerCase().split('-')[0];
            if (LANGS.includes(base)) return base;
        }
        return 'en';
    }

    const lang = initialLang();
    const t = (key) => (TEXTS[lang] && TEXTS[lang][key]) ?? TEXTS.en[key] ?? key;

    function applyTexts() {
        document.documentElement.lang = lang;
        document.querySelectorAll('[data-i18n]').forEach(el => { el.textContent = t(el.dataset.i18n); });
        document.title = 'Fikua Ohvea — ' + t('hero.title');
        document.querySelectorAll('[data-i18n-label]').forEach(el => { el.setAttribute('aria-label', t(el.dataset.i18nLabel)); });
        // Links in the language of the page. The legal texts are at fikua.com (fikua-website legal/ohvea); the licences, on the landing page.
        const code = LANGS.find(l => l === lang) || 'en';
        const notice = { ca: 'avis-legal', es: 'aviso-legal', en: 'legal-notice' }[code];
        const projects = { ca: 'projectes', es: 'proyectos', en: 'projects' }[code];
        const ohvea = { home: `https://ohvea.fikua.com/${code}/`, wallet: `https://ohvea-wallet.fikua.com/?lang=${code}`, fikua: `https://fikua.com/${code}/${projects}/` };
        document.querySelectorAll('[data-ohvea]').forEach(a => { a.href = ohvea[a.dataset.ohvea]; });
        document.querySelectorAll('[data-legal]').forEach(a => {
            a.href = a.dataset.legal === 'notice' ? `https://fikua.com/${code}/${notice}/` : (a.dataset.legal === 'licenses' ? `https://ohvea.fikua.com/${code}/legal/licenses/` : `https://fikua.com/${code}/legal/ohvea/${a.dataset.legal}/`);
        });
        document.querySelectorAll('[data-lang]').forEach(a => {
            const params = new URLSearchParams(location.search);
            params.set('lang', a.dataset.lang);
            a.href = '/?' + params;
            if (a.dataset.lang === code) a.setAttribute('aria-current', 'true');
        });
    }

    // --- Helpers
    function el(tag, attrs, ...children) {
        const node = document.createElement(tag);
        for (const [k, v] of Object.entries(attrs || {})) {
            if (k === 'class') node.className = v; else node.setAttribute(k, v);
        }
        children.forEach(c => node.append(c));
        return node;
    }
    const show = (id, on) => document.getElementById(id).classList.toggle('hidden', !on);

    // --- Catalogue
    function renderCatalogue() {
        const grid = document.getElementById('cases');
        grid.replaceChildren();
        for (const c of CASES) {
            const card = el('article', { class: 'card' + (c.live ? '' : ' soon') },
                el('h2', {}, t(`cases.${c.id}.title`)),
                el('p', {}, t(`cases.${c.id}.lead`)));
            if (c.live) {
                card.append(el('a', { class: 'btn btn-accent', href: `/?case=${c.id}` }, t('case.open')));
            } else {
                card.append(el('span', { class: 'badge' }, t('case.soon')));
            }
            grid.append(card);
        }
    }

    // --- One case
    let session = null;

    function renderCase(c, error) {
        document.getElementById('case-title').textContent = t(`cases.${c.id}.title`);
        document.getElementById('case-lead').textContent = t(`cases.${c.id}.lead`);
        document.getElementById('case-value').replaceChildren(...t(`cases.${c.id}.value`).map(v => el('li', {}, v)));
        document.getElementById('case-steps').replaceChildren(...t(`cases.${c.id}.steps`).map(v => el('li', {}, v)));

        const errorEl = document.getElementById('try-error');
        errorEl.textContent = error ? t(`error.${error}`) : '';
        errorEl.classList.toggle('hidden', !error);

        show('try', !session);
        show('result', !!session);
        if (session) {
            const dl = document.getElementById('claims');
            dl.replaceChildren();
            for (const name of c.claims) {
                dl.append(el('dt', {}, t(`claim.${name}`)), el('dd', {}, (session.claims || {})[name] || '—'));
            }
            document.getElementById('subject').textContent = session.sub || '';
        }
    }

    async function loadSession(c) {
        try {
            const res = await fetch(`${API_URL}/cases/${c.id}/auth/session`, { credentials: 'include' });
            session = res.ok ? await res.json() : null;
        } catch (_) {
            session = null;
        }
    }

    document.getElementById('btn-try').addEventListener('click', () => {
        const id = current().id;
        const ret = `/?case=${id}`;
        window.location.href = `${API_URL}/cases/${id}/auth/login?return=${encodeURIComponent(ret)}`;
    });

    document.getElementById('btn-logout').addEventListener('click', async () => {
        const id = current().id;
        try {
            const res = await fetch(`${API_URL}/cases/${id}/auth/logout`, { method: 'POST', credentials: 'include' });
            const body = await res.json().catch(() => ({}));
            if (body.logout_url) {
                window.location.href = body.logout_url;
                return;
            }
        } catch (_) { /* the backend is unreachable: show the case without a session */ }
        session = null;
        render();
    });

    // --- Routing: /?case=<id>
    const params = new URLSearchParams(window.location.search);
    const loginError = params.get('login_error');
    const current = () => CASES.find(c => c.live && c.id === params.get('case'));

    function render() {
        applyTexts();
        const c = current();
        show('catalogue', !c);
        show('case', !!c);
        if (c) renderCase(c, loginError); else renderCatalogue();
    }

    (async () => {
        const c = current();
        if (loginError) {
            params.delete('login_error');
            history.replaceState(null, '', '/?' + params.toString());
        }
        applyTexts(); // the session can take a while
        if (c) await loadSession(c);
        render();
    })();
})();
