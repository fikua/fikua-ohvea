(() => {
    // --- Language: the one of the link (?lang=), else the saved one, else the
    // browser's, else English.
    const LANGS = ['ca', 'es', 'en'];
    const LANG_KEY = 'ohvea-lang';
    const lang = [
        new URLSearchParams(location.search).get('lang'),
        localStorage.getItem(LANG_KEY),
        ...(navigator.languages || [navigator.language]).map(tag => tag.toLowerCase().split('-')[0]),
    ].find(l => LANGS.includes(l)) || 'en';
    localStorage.setItem(LANG_KEY, lang);
    document.documentElement.lang = lang;
    const texts = window.OHVEA_LANDING[lang];
    if (texts) document.querySelectorAll('[data-i18n]').forEach(el => { el.innerHTML = texts[el.dataset.i18n]; });

    // The pages of Ohvea that have the three languages open in this one.
    document.querySelectorAll('a[href^="https://ohvea-wallet."], a[href^="https://ohvea-demo."]').forEach(a => {
        const url = new URL(a.href);
        url.searchParams.set('lang', lang);
        a.href = url;
    });

    const select = document.getElementById('lang');
    select.value = lang;
    select.addEventListener('change', () => {
        localStorage.setItem(LANG_KEY, select.value);
        location.replace(location.pathname);
    });

    const toggle = document.getElementById('theme-toggle');
    const html = document.documentElement;

    const saved = localStorage.getItem('fikua-theme');
    if (saved) {
        html.setAttribute('data-theme', saved);
    } else if (window.matchMedia('(prefers-color-scheme: dark)').matches) {
        html.setAttribute('data-theme', 'dark');
    }

    toggle.addEventListener('click', () => {
        const current = html.getAttribute('data-theme');
        const next = current === 'dark' ? 'light' : 'dark';
        html.setAttribute('data-theme', next);
        localStorage.setItem('fikua-theme', next);
    });

    document.querySelectorAll('a[href^="#"]').forEach(link => {
        link.addEventListener('click', e => {
            const target = document.querySelector(link.getAttribute('href'));
            if (target) {
                e.preventDefault();
                target.scrollIntoView({ behavior: 'smooth', block: 'start' });
            }
        });
    });
})();
