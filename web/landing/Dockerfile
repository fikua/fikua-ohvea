# Fikua Ohvea landing page (web/landing): static files served by nginx.
# Build context: web/landing.

# The -otel variant ships ngx_otel_module (traces over OTLP/gRPC to the
# Collector, fikua-docs conv-observability.md); its nginx.conf does not
# load it, hence the sed.
FROM nginx:1.30.7-alpine-otel@sha256:a05474d618c6a5da1081380cb54728f53743bc295b04f6dc5378a6282c90d190

# Runs as the unprivileged nginx user: port 8080, pid file in /tmp, and
# the directories the entrypoint (envsubst) and nginx write to owned by it.
RUN sed -i -e '1i load_module modules/ngx_otel_module.so;' \
           -e '/^user /d' \
           -e 's#^pid .*#pid /tmp/nginx.pid;#' /etc/nginx/nginx.conf \
 && rm /etc/nginx/conf.d/default.conf \
 && chown -R nginx:nginx /etc/nginx/conf.d /var/cache/nginx
# The image's entrypoint runs envsubst on templates/*.template into
# conf.d/ at start, replacing only the variables defined here or in the
# compose file (nginx's own $variables are left alone).
ENV OTEL_TRACE=off \
    OTEL_EXPORTER_OTLP_GRPC_ENDPOINT=localhost:4317 \
    OTEL_SERVICE_NAME=fikua-ohvea-landing \
    DEPLOYMENT_ENVIRONMENT=prd
COPY nginx.conf /etc/nginx/templates/default.conf.template
COPY public/ /usr/share/nginx/html/

USER nginx
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
