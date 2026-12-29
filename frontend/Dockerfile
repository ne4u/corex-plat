# Build stage
FROM node:26-alpine AS builder
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

# Production stage
FROM docker.angie.software/angie:1.12.7-minimal
RUN apk add --no-cache openssl angie-module-headers-more && apk upgrade --no-cache \
    && sed -i "1i load_module modules/ngx_http_headers_more_filter_module.so;" /etc/angie/angie.conf \
    # The image starts a worker per CPU with 65536 connections each. That takes
    # about 30 MB per worker, too much for a control panel on a big machine.
    && sed -i -E "s/^(worker_processes +).*/\12;/; s/^( *worker_connections +).*/\14096;/" /etc/angie/angie.conf \
    && grep -Eq "^worker_processes +2;" /etc/angie/angie.conf && grep -Eq "worker_connections +4096;" /etc/angie/angie.conf
COPY --from=builder /app/dist /usr/share/angie/html
COPY angie.conf /etc/angie/http.d/default.conf
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 80 443
ENTRYPOINT ["/entrypoint.sh"]
CMD ["angie", "-g", "daemon off;"]
