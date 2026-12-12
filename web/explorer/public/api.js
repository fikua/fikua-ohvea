// The OpenAPI specification of each Ohvea service, shown with Swagger UI.
// The services serve only /openapi.yaml; this page has the viewer.
(() => {
    const SERVICES = {
        issuer: { name: 'Issuer', spec: 'https://ohvea-issuer.fikua.com/openapi.yaml' },
        'relying-party': { name: 'Relying party', spec: 'https://ohvea-relying-party.fikua.com/openapi.yaml' },
        'attestation-registry': { name: 'Attestation registry', spec: 'https://ohvea-attestation-registry.fikua.com/openapi.yaml' },
    };
    const wanted = new URLSearchParams(window.location.search).get('service');
    const current = SERVICES[wanted] ? wanted : 'issuer';

    document.getElementById('tabs').replaceChildren(...Object.entries(SERVICES).map(([key, s]) =>
        el('a', { href: '/api.html?service=' + key, 'aria-current': key === current ? 'page' : null }, s.name)));
    document.getElementById('spec-link').replaceChildren('Specification: ', link(SERVICES[current].spec));

    window.SwaggerUIBundle({
        url: SERVICES[current].spec,
        dom_id: '#swagger-ui',
        presets: [window.SwaggerUIBundle.presets.apis],
    });
})();
