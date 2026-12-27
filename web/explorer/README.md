# Fikua Ohvea — Explorer

Read-only view of what the Ohvea services publish. Served at
**<https://ohvea-explorer.fikua.com>** from Cloudflare Workers (static
assets only, no Worker code).

| Page | Shows | Reads |
| --- | --- | --- |
| `/catalogue.html` | the attestation rulebooks; `?id=<scheme id>` shows one in full | `ohvea-attestation-registry.fikua.com/api/v1/schemes` |
| `/trust-lists.html` | the Lists of Trusted Entities and their latest version | `ohvea-trust.fikua.com/lote` |
| `/relying-parties.html` | the register of relying parties, with a search | `ohvea-registrar.fikua.com/wrp` |
| `/api.html?service=<name>` | the OpenAPI spec of the issuer, the relying party or the attestation registry (Swagger UI) | `<service>/openapi.yaml` |

The services have no pages of their own for this: they serve JSON and
answer with CORS headers. The explorer sends no credentials. Data from the
APIs is always written as text (`textContent`), never as HTML. Swagger UI
comes from cdnjs, pinned to one version with Subresource Integrity.

## What lives here

```text
.
├── public/          the site, published as is (no build step)
│   ├── index.html, catalogue.html, trust-lists.html, relying-parties.html, api.html
│   ├── common.js    service URLs and DOM helpers
│   ├── catalogue.js, trust-lists.js, relying-parties.js, api.js
│   ├── style.css
│   └── favicon.svg
└── wrangler.toml    Cloudflare Workers configuration (custom domain ohvea-explorer.fikua.com)
```

## Hosting

- **Production:** Cloudflare Workers, project `fikua-ohvea-explorer`, deployed by the job `deploy-explorer` of the monorepo's CI on every push to `main` (shared workflow `worker-deploy.yml`, `wrangler deploy`).
- **Local preview:** `npx wrangler dev`. The pages read the production services; change `OHVEA` in `public/common.js` to use local ones.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
