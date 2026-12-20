import { readFileSync } from 'node:fs';
import { beforeEach, describe, expect, it } from 'vitest';
import { initI18n, pickLang, setLang, t, tr, translateDom } from './i18n';

// What is the same in every language.
const NOT_TRANSLATED = ['Fikua', 'Fikua Ohvea', '·', 'hola@fikua.com', '×', 'Català', 'Español', 'English', 'openid-credential-offer://?credential_offer=...'];

describe('pickLang', () => {
    it('prefers the link, then the saved language, then the browser', () => {
        expect(pickLang('?lang=es', 'ca', ['en-GB'])).toBe('es');
        expect(pickLang('', 'ca', ['en-GB'])).toBe('ca');
        expect(pickLang('', null, ['fr-FR', 'ca-ES'])).toBe('ca');
    });

    it('ignores a language it does not have', () => {
        expect(pickLang('?lang=fr', null, ['de'])).toBe('en');
        expect(pickLang('?lang=__proto__', 'constructor', [])).toBe('en');
    });
});

describe('texts', () => {
    beforeEach(() => setLang('en'));

    it('translates, and returns an unknown text as it is', () => {
        expect(t('Decline')).toBe('Decline');
        setLang('ca');
        expect(t('Decline')).toBe('Rebutja');
        expect(tr('Token request failed: 400')).toBe('Token request failed: 400');
        expect(tr('constructor')).toBe('constructor');
        expect(document.documentElement.lang).toBe('ca');
    });

    it('has a translation for every text and label of index.html', () => {
        const page = new DOMParser().parseFromString(readFileSync('index.html', 'utf8'), 'text/html');
        page.querySelectorAll('svg, script').forEach(el => el.remove());
        const texts: string[] = [];
        const walker = page.createTreeWalker(page.body, NodeFilter.SHOW_TEXT);
        while (walker.nextNode()) texts.push((walker.currentNode as Text).data.trim().replace(/\s+/g, ' '));
        page.querySelectorAll('[aria-label], [placeholder]').forEach(el => {
            texts.push(el.getAttribute('aria-label') ?? '', el.getAttribute('placeholder') ?? '');
        });
        setLang('ca');
        const same = new Set(['Format', 'Logs']);
        const missing = texts.filter(x => x && !NOT_TRANSLATED.includes(x) && !same.has(x) && tr(x) === x);
        expect(missing).toEqual([]);
    });

    it('translates the page and keeps the markup', () => {
        document.body.innerHTML = '<button aria-label="Go back"><svg></svg>\n  Scan QR\n</button><p>Other</p>';
        setLang('es');
        translateDom(document.body);
        expect(document.querySelector('button')!.textContent!.trim()).toBe('Escanea un QR');
        expect(document.querySelector('button')!.getAttribute('aria-label')).toBe('Atrás');
        expect(document.querySelector('svg')).not.toBeNull();
        expect(document.querySelector('p')!.textContent).toBe('Other');
    });
});

describe('initI18n', () => {
    it('translates the page and links the legal texts in its language', () => {
        localStorage.setItem('ohvea-lang', 'es');
        document.body.innerHTML = '<a data-link="privacy">Privacy</a><a data-link="notice">Legal notice</a><a data-link="fikua">Fikua</a>'
            + '<a data-lang="ca">Català</a><a data-lang="es">Español</a>';
        initI18n();
        const [privacy, notice, fikua] = document.querySelectorAll('a');
        expect([privacy.textContent, privacy.href]).toEqual(['Privacidad', 'https://ohvea.fikua.com/es/legal/privacy/']);
        expect([notice.textContent, notice.href]).toEqual(['Aviso legal', 'https://fikua.com/es/aviso-legal/']);
        expect(fikua.href).toBe('https://fikua.com/es/proyectos/');
        expect(document.querySelector('[aria-current]')!.textContent).toBe('Español');
    });
});
