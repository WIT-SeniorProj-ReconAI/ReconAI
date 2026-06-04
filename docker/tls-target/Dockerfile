# A tiny HTTPS server with a self-signed cert, used as an authorized TLS target
# when testing the `tls` (sslyze) scan module. Lab use only.
FROM nginx:1.27-alpine

RUN apk add --no-cache openssl \
    && mkdir -p /etc/nginx/certs \
    && openssl req -x509 -nodes -newkey rsa:2048 -days 3650 \
        -keyout /etc/nginx/certs/tls.key \
        -out /etc/nginx/certs/tls.crt \
        -subj "/CN=tls-target"

COPY nginx.conf /etc/nginx/conf.d/default.conf

EXPOSE 443
