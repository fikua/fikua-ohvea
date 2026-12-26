// Builds ohvea.fikua.com into dist/: one page per language, texts in content.js.
const fs = require('fs');
const path = require('path');

const ROOT = __dirname;
const DIST = path.join(ROOT, 'dist');
const SITE_URL = 'https://ohvea.fikua.com';
const LANGS = { ca: 'Català', es: 'Español', en: 'English' };
const { TEXTS, CONFORMANCE } = require('./content.js');
const { LEGAL } = require('./legal.js');

// The legal texts of Ohvea at fikua.com, in footer order.
const FIKUA_LEGAL = ['privacy', 'terms', 'cookies'];

// Visit counts: Umami on our own server (fikua-website#26; fikua-platform-iac
// projects/fikua-analytics). The script writes nothing in the browser and the
// server keeps no IP; the privacy policy of fikua.com names this page.
// The id is public by design. async: a stopped server never holds the page.
// crossorigin: no cookie travels. data-domains: a local copy is not counted.
// data-exclude-search and -hash: no query string or fragment, which can carry
// the id of an advert.
const STATS = 'https://stats.fikua.com';
const MEASURE = `<script async src="${STATS}/script.js" crossorigin="anonymous" data-website-id="fa45b169-2e6c-46e6-bad2-dbe68cd99a35" data-domains="ohvea.fikua.com" data-do-not-track="true" data-exclude-search="true" data-exclude-hash="true"></script>`;

// A link to write to us. The script counts the click; without it, it is an
// ordinary mailto link.
const MAIL_LINK = 'href="mailto:hola@fikua.com" data-umami-event="mail"';

// No inline script or style: the policy needs no hashes.
const HEADERS = `/*
  Content-Security-Policy: default-src 'none'; script-src 'self' ${STATS}; style-src 'self'; img-src 'self' data:; font-src 'self'; media-src 'self'; connect-src 'self' ${STATS}; base-uri 'none'; form-action 'none'; frame-ancestors 'none'
  X-Frame-Options: DENY
  X-Content-Type-Options: nosniff
  Referrer-Policy: strict-origin-when-cross-origin
`;

const LOGO = '<svg width="28" height="28" viewBox="0 0 500 500" aria-hidden="true"><g stroke-width="46" stroke-linecap="round"><line x1="250" y1="210" x2="250" y2="40" stroke="#E1241A"/><line x1="285" y1="230" x2="432" y2="145" stroke="#F6C915"/><line x1="285" y1="270" x2="432" y2="355" stroke="#0E1116"/><line x1="250" y1="290" x2="250" y2="460" stroke="#1A4C9C"/><line x1="215" y1="270" x2="68" y2="355" stroke="#F6C915"/><line x1="215" y1="230" x2="68" y2="145" stroke="#0E1116"/></g></svg>';

const card = ([name, text]) => `<li><h3>${name}</h3><p>${text}</p></li>`;
const items = list => list.map(i => `<li>${i}</li>`).join('\n          ');

// The header and the footer around a page. meta.path: what follows /<lang>/.
function shell(lang, meta, main) {
  const t = TEXTS[lang];
  const home = meta.path ? `/${lang}/` : '';
  const languages = Object.entries(LANGS)
    .map(([l, name]) => `<a href="/${l}/${meta.path}" lang="${l}" hreflang="${l}"${l === lang ? ' aria-current="true"' : ''}>${name}</a>`).join('');
  return `<!DOCTYPE html>
<html lang="${lang}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${meta.title}</title>
  <meta name="description" content="${meta.description}">
  <meta name="theme-color" content="#FFFFFF">
  <link rel="canonical" href="${SITE_URL}/${lang}/${meta.path}">
  ${Object.keys(LANGS).map(l => `<link rel="alternate" hreflang="${l}" href="${SITE_URL}/${l}/${meta.path}">`).join('\n  ')}
  <link rel="alternate" hreflang="x-default" href="${SITE_URL}/${meta.path && `en/${meta.path}`}">
  <meta property="og:title" content="${meta.title}">
  <meta property="og:description" content="${meta.description}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="${SITE_URL}/${lang}/${meta.path}">
  <meta property="og:image" content="https://fikua.com/assets/img/og-default.png">
  <link rel="icon" type="image/svg+xml" href="/assets/img/favicon.svg">
  <link rel="apple-touch-icon" href="/assets/img/apple-touch-icon.png">
  <link rel="preload" href="/assets/fonts/Geist-Variable.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="/assets/style.css">
  ${MEASURE}
</head>
<body>
  <a href="#main" class="skip-link">${t.skip}</a>
  <header class="nav">
    <div class="in">
      <a class="brand" href="/${lang}/">${LOGO} Fikua Ohvea</a>
      <nav aria-label="${t.nav.label}">
        <a href="${home}#que">${t.nav.what}</a>
        <a href="${home}#com">${t.nav.how}</a>
        <a href="${home}#prova">${t.nav.trying}</a>
        <a href="${home}#estat">${t.nav.state}</a>
        <a class="btn" href="https://ohvea-demo.fikua.com/?lang=${lang}">${t.demo}</a>
      </nav>
    </div>
  </header>

${main}  <footer class="foot">
    <div class="in">
      <span>${t.foot.by} <a href="https://fikua.com/${lang}/${t.foot.projectsPath}/">Fikua</a></span>
      <nav aria-label="${t.foot.legal}">
        <a href="${LEGAL[lang].notice[1]}">${LEGAL[lang].notice[0]}</a>
        ${FIKUA_LEGAL.map(id => `<a href="https://fikua.com/${lang}/legal/ohvea/${id}/">${t.foot[id]}</a>`).join('\n        ')}
        <a href="/${lang}/legal/licenses/">${LEGAL[lang].docs.licenses[0]}</a>
        <a ${MAIL_LINK}>hola@fikua.com</a>
      </nav>
      <nav aria-label="${t.foot.language}">${languages}</nav>
    </div>
  </footer>
</body>
</html>
`;
}

function page(lang) {
  const t = TEXTS[lang];
  const video = ([id, title]) => `
          <li><figure>
            <video controls muted playsinline preload="none" width="1280" height="800" poster="/assets/video/${id}.webp">
              <source src="/assets/video/${id}.mp4" type="video/mp4">
              <track kind="captions" src="/assets/video/${id}.${lang}.vtt" srclang="${lang}" label="${LANGS[lang]}" default>
            </video>
            <figcaption>${title}</figcaption>
          </figure></li>`;
  return shell(lang, { title: t.title, description: t.description, path: '' }, `  <main id="main">
    <section class="hero" aria-labelledby="t-hero">
      <div class="in">
        <div>
          <span class="status">Sandbox</span>
          <h1 id="t-hero">${t.hero.title}</h1>
          <p class="sub">${t.hero.sub}</p>
          <p class="note">${t.hero.note}</p>
          <div class="acts">
            <a class="btn" href="https://ohvea-wallet.fikua.com/?lang=${lang}">${t.hero.wallet}</a>
            <a class="btn second" href="#com">${t.nav.how}</a>
          </div>
        </div>
        <figure class="shot"><img src="/assets/img/cartera.webp" width="800" height="500" alt="${t.hero.alt}"></figure>
      </div>
    </section>

    <section class="sec" id="que" aria-labelledby="t-que">
      <div class="in">
        <h2 id="t-que">${t.what.title}</h2>
        <p class="lead">${t.what.lead}</p>
        <ol class="chain">${t.what.roles.map(card).join('')}</ol>
        <h3 class="sub2">${t.what.trustTitle}</h3>
        <ul class="cards four">${t.what.trust.map(card).join('')}</ul>
      </div>
    </section>

    <section class="sec" id="com" aria-labelledby="t-com">
      <div class="in">
        <h2 id="t-com">${t.how.title}</h2>
        <p class="lead">${t.how.lead}</p>
        <ol class="steps">
          ${items(t.how.steps)}
        </ol>
      </div>
    </section>

    <section class="sec" id="videos" aria-labelledby="t-videos">
      <div class="in">
        <h2 id="t-videos">${t.videos.title}</h2>
        <p class="lead">${t.videos.lead}</p>
        <ul class="videos">${t.videos.items.map(video).join('')}
        </ul>
      </div>
    </section>

    <section class="sec" id="prova" aria-labelledby="t-prova">
      <div class="in">
        <h2 id="t-prova">${t.trying.title}</h2>
        <p class="lead">${t.trying.lead}</p>
        <ol class="steps">
          ${items(t.trying.steps)}
        </ol>
      </div>
    </section>

    <section class="sec" id="estat" aria-labelledby="t-estat">
      <div class="in">
        <h2 id="t-estat">${t.conf.title}</h2>
        <p class="lead">${t.conf.lead}</p>
        <div class="tbl"><table>
          <thead><tr>${t.conf.head.map(h => `<th scope="col">${h}</th>`).join('')}</tr></thead>
          <tbody>${CONFORMANCE.map((r, i) => `<tr><th scope="row">${t.conf.plans[i]}</th>${r.map(n => `<td>${n}</td>`).join('')}</tr>`).join('')}</tbody>
        </table></div>
        <p class="small">${t.conf.note}</p>
        <h3 class="sub2">${t.missing.title}</h3>
        <ul class="list">
          ${items(t.missing.items)}
        </ul>
      </div>
    </section>

    <section class="sec" id="public" aria-labelledby="t-public">
      <div class="in">
        <h2 id="t-public">${t.open.title}</h2>
        <ul class="list">
          ${items(t.open.items)}
        </ul>
      </div>
    </section>

    <section class="sec end" aria-labelledby="t-end">
      <div class="in">
        <div><h2 id="t-end">${t.end.title}</h2><p class="lead">${t.end.lead}</p></div>
        <div class="acts"><a class="btn" ${MAIL_LINK}>${t.end.mail}</a></div>
      </div>
    </section>
  </main>

`);
}

function legalPage(lang, id) {
  const { docs, updated, back } = LEGAL[lang];
  const [title, body] = docs[id];
  return shell(lang, { title: `${title} | Fikua Ohvea`, description: `Fikua Ohvea: ${title.toLowerCase()}`, path: `legal/${id}/` }, `  <main id="main" class="page legal">
    <p><a href="/${lang}/">← ${back}</a></p>
    <h1>${title}</h1>
${body}
    <p class="small">${updated}</p>
  </main>

`);
}

fs.rmSync(DIST, { recursive: true, force: true });
fs.cpSync(path.join(ROOT, 'assets'), path.join(DIST, 'assets'), { recursive: true });
for (const [from, to] of [['style.css', 'assets/style.css'], ['root.js', 'assets/root.js'], ['root.html', 'index.html'], ['404.html', '404.html']]) {
  fs.copyFileSync(path.join(ROOT, 'src', from), path.join(DIST, to));
}
for (const lang of Object.keys(LANGS)) {
  fs.mkdirSync(path.join(DIST, lang), { recursive: true });
  fs.writeFileSync(path.join(DIST, lang, 'index.html'), page(lang));
  for (const id of Object.keys(LEGAL[lang].docs)) {
    const dir = path.join(DIST, lang, 'legal', id);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'index.html'), legalPage(lang, id));
  }
}
fs.writeFileSync(path.join(DIST, '_headers'), HEADERS);
// The legal texts moved to fikua.com: the old addresses keep working.
fs.writeFileSync(path.join(DIST, '_redirects'), Object.keys(LANGS).flatMap(l => FIKUA_LEGAL.map(id => `/${l}/legal/${id}/ https://fikua.com/${l}/legal/ohvea/${id}/ 301`)).join('\n') + '\n');
fs.writeFileSync(path.join(DIST, 'robots.txt'), `User-agent: *\nAllow: /\n\nSitemap: ${SITE_URL}/sitemap.xml\n`);
fs.writeFileSync(path.join(DIST, 'sitemap.xml'), `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${Object.keys(LANGS).map(l => `  <url><loc>${SITE_URL}/${l}/</loc></url>`).join('\n')}\n</urlset>\n`);
console.log('Built ohvea.fikua.com to dist/');
