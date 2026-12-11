# Fikua Ohvea — Landing page

Landing page of Fikua Ohvea, the lab of the European digital identity
ecosystem. Served at **<https://ohvea.fikua.com>** (nginx, image
`ghcr.io/fikua/fikua-ohvea-landing`).

## What lives here

```text
.
├── public/         the site, copied as is into the image
│   ├── index.html
│   ├── style.css
│   ├── app.js      Theme toggle
│   ├── favicon.svg
│   └── shared/     404.html, 50x.html, favicon
├── nginx.conf      nginx template of the image (/healthz, error pages, OTel)
└── Dockerfile
```

The site is **fully static** — no build step.

## Hosting

- **Production:** `fikua-platform-iac/projects/fikua-ohvea`, behind Traefik;
  DNS in `fikua-platform-iac/tofu/`. CI publishes the image on every push to
  `main`.
- **Local preview:** `docker build -t fikua-ohvea-landing . && docker run --rm -p 8080:8080 fikua-ohvea-landing`,
  or open `public/index.html`.

## License

Apache-2.0. See [LICENSE](../../LICENSE).
