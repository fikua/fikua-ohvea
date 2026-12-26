# Fikua Ohvea — Landing page

Landing page of Fikua Ohvea, the lab of the European digital identity
ecosystem. Served at **<https://ohvea.fikua.com>** from Cloudflare Workers
(static assets only, no Worker code).

## What lives here

```text
.
├── build.js        writes dist/: /ca/, /es/, /en/, the root and _headers
├── content.js      the texts and the conformance results
├── legal.js        third-party licences of the Ohvea sites
├── src/            style.css, root.js (language of the root page), root.html, 404.html
├── assets/         font (OFL), logo, pictures and videos with captions
└── wrangler.toml   Cloudflare Workers configuration (custom domain ohvea.fikua.com)
```

`node build.js` builds it; there are no dependencies. The acceptance tests need
Playwright: `npm ci && npx playwright install chromium && npm test`.

- **Language.** One page per language. The root goes to the one of the link
  (`/?lang=ca`), else the browser's, else English.
- **Facts.** The texts say what works and what is missing. They come from
  fikua-docs `docs/ohvea`. When a gap closes, or the weekly conformance run
  changes, change `content.js`.
- **Legal texts.** Privacy, terms and cookies of every Ohvea site are at
  fikua.com (`fikua.com/<lang>/legal/ohvea/...`, fikua-website `legal/ohvea`).
  The old addresses here redirect there (`_redirects`). Only the licences stay
  here, at `/<lang>/legal/licenses/`.
- **Visit counts.** Visits and clicks to write, with Umami on our own server
  (`STATS` in `build.js`). No cookies and no IP. The privacy policy of fikua.com
  says so.
- **Brand.** Header, footer and order of the sections follow fikua-docs
  `docs/brand.md`, "Webs".
- **Videos.** Recorded against the real services on a developer's machine, with
  a stand-in for Fikua Sign and Keycloak, and invented data. Never recorded in
  production.

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-landing`, deployed by the job `deploy-landing` of the monorepo's CI on every push to `main` (shared workflow `worker-deploy.yml`, `wrangler deploy`). Every frontend is served from Cloudflare and every backend from the VPS (fikua-docs ADR 0008 and ADR 0019, frontend exception).
- **Local preview:** `npx wrangler dev`, after `node build.js`.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
