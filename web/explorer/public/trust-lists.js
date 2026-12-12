// The Lists of Trusted Entities, read from the trust-lists service
// (GET /lote): the scheme operator and every list with its latest version.
(async () => {
    const body = document.getElementById('lists');
    const base = OHVEA.trustLists + '/lote/';
    const day = t => t ? t.slice(0, 10) : '—';
    try {
        const index = await getJSON(OHVEA.trustLists + '/lote');
        document.getElementById('operator').replaceChildren(
            'Scheme operator: ', el('strong', {}, index.schemeOperator),
            '. Each list is a LoTE (ETSI TS 119 602) in JSON, signed with compact JAdES. The list ',
            el('a', { href: base + 'lists.json' }, 'lists'), ' points to all the others.');
        body.replaceChildren(...index.lists.map(l => el('tr', {},
            el('td', {}, el('strong', {}, l.name), el('br'), l.title),
            el('td', {}, el('code', {}, l.loteType)),
            ...(l.sequence
                ? [el('td', {}, l.sequence), el('td', {}, l.listIssueDateTime.replace('T', ' ').replace('Z', ' UTC')), el('td', {}, day(l.nextUpdate)),
                   el('td', {}, el('a', { href: base + encodeURIComponent(l.name) }, 'signed (JWS)'), el('br'),
                       el('a', { href: base + encodeURIComponent(l.name) + '.json' }, 'JSON'), el('br'),
                       el('a', { href: base + encodeURIComponent(l.name) + '/history' }, 'history'))]
                : [el('td', { colspan: '4', class: 'muted' }, 'not issued yet')]))));
    } catch (err) {
        body.replaceChildren(el('tr', {}, el('td', { colspan: '6', class: 'error' }, 'The lists could not be read: ' + err.message)));
    }
})();
