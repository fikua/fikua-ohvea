// The register of wallet-relying parties, for people (Reg_04). It reads every
// page of GET /wrp once and searches here.
(() => {
    const state = document.getElementById('state');
    const list = document.getElementById('parties');
    const input = document.getElementById('q');
    let parties = [];

    const text = values => (values || []).map(v => v.content).join(' / ');
    const day = t => (t ? t.slice(0, 10) : '');
    const claims = c => (c.claims && c.claims.length ? c.claims.map(x => x.path.map(p => p ?? '*').join('.')).join(', ') : 'all the data');
    const type = c => (c.meta?.vct_values || [c.meta?.doctype_value]).filter(Boolean).join(', ');

    function status(entity) {
        if (entity.revokedAt) return el('span', { class: 'badge' }, 'revoked ' + day(entity.revokedAt));
        if (entity.status && entity.status !== 'active') return el('span', { class: 'badge' }, entity.status);
        return el('span', { class: 'badge' }, 'active');
    }

    function use(u) {
        return el('li', {}, el('strong', {}, text(u.purpose)), ' ', status(u), el('br'),
            (u.credentials || []).map(c => [el('code', {}, type(c)), ': ', claims(c), el('br')]),
            (Array.isArray(u.privacyPolicy) ? u.privacyPolicy : [u.privacyPolicy]).filter(Boolean)
                .map(p => [link(p.policyURI || p, 'Privacy policy'), ' ']));
    }

    function service(s) {
        return el('section', {}, el('h3', {}, s.serviceTradeName, ' ', status(s)),
            el('p', {}, text((s.srvDescription || []).flat())),
            s.supportURI ? el('p', {}, 'Support and data deletion: ', link([s.supportURI].flat()[0])) : null,
            s.intendedUses?.length ? [el('p', {}, 'What it asks for, and why:'), el('ul', {}, s.intendedUses.map(use))] : null);
    }

    function party(p) {
        const a = p.supervisoryAuthority || {};
        return el('article', { class: 'card' },
            el('h2', {}, p.tradeName || p.legalPerson?.legalName?.[0] || p.identifier[0].identifier, ' ', status(p)),
            el('p', {}, [p.legalPerson?.legalName].flat().filter(Boolean).join(' / '), ' · ',
                p.identifier.map(i => i.identifier).join(', '), ' · ', p.country, p.isPSB ? ' · public sector body' : ''),
            (p.services || []).map(service),
            a.name ? el('p', {}, 'To complain about how it uses your data: ', a.formURI ? link([a.formURI].flat()[0], a.name) : a.name) : null);
    }

    function show() {
        const words = input.value.trim().toLowerCase();
        const found = parties.filter(p => JSON.stringify([p.tradeName, p.legalPerson, p.identifier, (p.services || []).map(s => s.serviceTradeName)]).toLowerCase().includes(words));
        state.textContent = found.length === 1 ? '1 organisation' : `${found.length} organisations`;
        list.replaceChildren(...found.map(party));
    }

    document.getElementById('search').addEventListener('submit', e => { e.preventDefault(); show(); });
    input.addEventListener('input', show);

    (async () => {
        try {
            let cursor = '';
            do {
                const page = await getSigned(OHVEA.registrar + '/wrp' + (cursor ? '?cursor=' + encodeURIComponent(cursor) : ''));
                parties.push(...page.data);
                cursor = page.pagination?.has_next_page ? page.pagination.next_cursor : '';
            } while (cursor);
            show();
        } catch (err) {
            state.className = 'error';
            state.textContent = 'The register could not be read: ' + err.message;
        }
    })();
})();
