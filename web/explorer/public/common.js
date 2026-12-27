// Shared by every page of the explorer. The explorer only reads the public
// APIs of the Ohvea services, cross-origin; the services answer with CORS
// headers. It never sends credentials.
const OHVEA = {
    registry: 'https://ohvea-attestation-registry.fikua.com',
    registrar: 'https://ohvea-registrar.fikua.com',
    trustLists: 'https://ohvea-trust.fikua.com',
};

// el builds an element. Text always goes in as textContent, never as HTML.
function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
        if (v !== undefined && v !== null) node.setAttribute(k, v);
    }
    for (const c of children.flat()) {
        if (c === null || c === undefined || c === '') continue;
        node.append(c instanceof Node ? c : document.createTextNode(String(c)));
    }
    return node;
}

// link makes an anchor only for http(s) URLs; anything else stays text.
function link(href, text) {
    try {
        const u = new URL(href);
        if (u.protocol === 'https:' || u.protocol === 'http:') {
            return el('a', { href: u.href, rel: 'noopener' }, text || href);
        }
    } catch { /* not a URL */ }
    return document.createTextNode(text || href || '');
}

async function getJSON(url) {
    const res = await fetch(url, { credentials: 'omit' });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    return res.json();
}

// getSigned reads the payload of a compact JWS. It does not check the signature.
async function getSigned(url) {
    const res = await fetch(url, { credentials: 'omit' });
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    const payload = (await res.text()).split('.')[1].replace(/-/g, '+').replace(/_/g, '/');
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(payload), c => c.charCodeAt(0))));
}

function dash(v) { return v ? v : '—'; }
