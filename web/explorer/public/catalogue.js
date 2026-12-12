// The catalogue of attestations, read from the attestation registry
// (GET /api/v1/schemes). Without ?id it lists the rulebooks; with ?id it
// shows one in full.
(async () => {
    const view = document.getElementById('view');
    const id = new URLSearchParams(window.location.search).get('id');
    try {
        const all = await getJSON(OHVEA.registry + '/api/v1/schemes');
        if (!id) {
            view.replaceChildren(list(all));
            return;
        }
        const def = all.find(d => d.scheme.id === id);
        view.replaceChildren(def ? detail(def) : el('p', { class: 'error' }, `No attestation with scheme id ${id}.`));
        if (def) document.title = def.rulebook.attestationType + ' — Fikua Ohvea explorer';
    } catch (err) {
        view.replaceChildren(el('p', { class: 'error' }, 'The catalogue could not be read: ' + err.message));
    }

    function list(all) {
        const rows = all.map(d => el('tr', {},
            el('td', {}, el('a', { href: '/catalogue.html?id=' + encodeURIComponent(d.scheme.id) }, d.rulebook.attestationType)),
            el('td', {}, el('code', {}, d.scheme.id)),
            el('td', {}, (d.scheme.supportedFormats || []).map(f => [el('span', { class: 'badge' }, f), ' '])),
            el('td', {}, dash(d.rulebook.category)),
            el('td', {}, d.rulebook.status)));
        return el('div', {},
            el('h1', {}, 'Attestation rulebooks'),
            el('p', { class: 'muted' }, 'The Catalogue of Attestations of the attestation registry (ARF, ETSI TS 119 472).'),
            el('div', { class: 'table-wrap' }, el('table', {},
                el('thead', {}, el('tr', {}, ['Attestation type', 'Scheme ID', 'Format', 'Category', 'Status'].map(h => el('th', {}, h)))),
                el('tbody', {}, rows))));
    }

    function detail(d) {
        const r = d.rulebook, s = d.scheme;
        const meta = [
            ['Scheme ID', el('code', {}, s.id)],
            ['Catalogue ID', el('code', {}, dash(s.catalogueId))],
            ['Version', r.version],
            ['Status', r.status],
            ['Contact', r.contact ? link(r.contact) : '—'],
            ['Category', dash(r.category)],
            ['Assurance level', s.attestationLoS],
            ['Binding type', s.bindingType],
            ['Revocation', dash(r.revocation)],
        ];
        if (r.revocationListUrl) meta.push(['Revocation list', link(r.revocationListUrl)]);
        if (r.documentUri) meta.push(['Full rulebook', link(r.documentUri)]);
        for (const u of s.schemaURIs || []) meta.push([`Schema (${u.formatIdentifier})`, link(u.uri)]);

        const section = el('section', { class: 'meta' },
            el('dl', {}, meta.map(([k, v]) => [el('dt', {}, k), el('dd', {}, v)])));
        if (r.legalBasis && r.legalBasis.length) {
            section.append(el('h3', {}, 'Legal basis'), el('ul', {}, r.legalBasis.map(b => el('li', {}, b))));
        }
        if (r.trustAnchorDescription) {
            section.append(el('h3', {}, 'Trust anchors'), el('p', {}, r.trustAnchorDescription));
        }

        const schemas = (s.schemas || []).map(fs => el('section', { class: 'format-schema' },
            el('h2', {}, fs.format + ' — ', el('code', {}, fs.typeIdentifier)),
            el('div', { class: 'table-wrap' }, el('table', {},
                el('thead', {}, el('tr', {}, ['Data identifier', 'Path', 'Data type', 'Presence', 'Namespace', 'Disclosable', 'Allowed values'].map(h => el('th', {}, h)))),
                el('tbody', {}, (fs.claims || []).map(c => el('tr', {},
                    el('td', {}, c.dataIdentifier),
                    el('td', {}, el('code', {}, (c.path || []).join('.'))),
                    el('td', {}, c.dataType),
                    el('td', {}, el('span', { class: 'badge presence-' + c.presence }, c.presence)),
                    el('td', {}, c.namespace ? el('code', {}, c.namespace) : '—'),
                    el('td', {}, dash(c.disclosability)),
                    el('td', {}, c.enum && c.enum.length ? c.enum.join(', ') : '—'))))))));

        return el('div', {},
            el('a', { href: '/catalogue.html', class: 'back' }, '← All rulebooks'),
            el('h1', {}, r.attestationType),
            section,
            schemas);
    }
})();
