# Fikua Ohvea — Landing page

Landing page of Fikua Ohvea, the lab of the European digital identity
ecosystem. Served at **<https://ohvea.fikua.com>** from Cloudflare Workers
(static assets only, no Worker code).

## What lives here

```text
.
├── public/         the site, published as is
│   ├── index.html
│   ├── style.css
│   ├── app.js      Theme and language
│   ├── i18n.js     Catalan and Spanish texts
│   ├── favicon.svg
│   └── shared/     404.html, 50x.html, favicon
└── wrangler.toml   Cloudflare Workers configuration (custom domain ohvea.fikua.com)
```

The site is **fully static** — no build step.

The page is in Catalan, Spanish and English. The language is the one of the
link (`?lang=ca`), else the saved one, else the browser's, else English. The English
texts are in `index.html`; the others, in `i18n.js`.

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-landing`, deployed by the job `deploy-landing` of the monorepo's CI on every push to `main` (shared workflow `worker-deploy.yml`, `wrangler deploy`). Every frontend is served from Cloudflare and every backend from the VPS (fikua-docs ADR 0008 and ADR 0019, frontend exception).
- **Local preview:** `npx wrangler dev`, or open `public/index.html`.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
