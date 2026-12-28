# syntax=docker/dockerfile:1
# coreX plat data-plane image: Angie + AWS-LC + ngx_http_xngin_module.
#
# Replaces the HAProxy image from corex_manager. Built entirely from source:
#   Stage 1  AWS-LC (TLS stack — fastest measured, QUIC/h3, FIPS-capable, ML-KEM)
#   Stage 2  module sources (xngin + off-the-shelf nginx modules)
#   Stage 3  Angie build (verify AWS-LC linkage baked in)
#   Stage 4  our response filters in Rust, against the Angie of stage 3
#   Stage 5  slim runtime
#
# Angie's third-party module packages are what our own modules replace:
#   - google/ngx_brotli              (replaces compression Rust module, brotli half)
#   - tokers/zstd-nginx-module       (replaces compression Rust module, zstd half)
#   - leev/ngx_http_geoip2_module    (replaces geoip2 Rust module)
#   - openresty/headers-more         (simple resp_transform cases)
#   - limithit/ngx_dynamic_limit_req (timed IP bans; Valkey/Redis-backed)
#   - nginx-modules/ngx_cache_purge  (cache purge API parity)
#
# Images are converted to WebP by ne4u/nginx-recode, which will also take over
# from ngx_brotli and zstd-nginx-module. Nothing uses Angie's image filter any
# more. It is still here because a new container starts with the angie.conf of
# the one before, which may load it.
#
# Verified pairings: xngin CI tests Angie 1.12.x (1.12.6) + AWS-LC >= v1.58.0.

ARG ANGIE_VERSION=1.12.6
ARG AWSLC_TAG=v1.58.0
# Same commit as policy-agent/vendor/xngin-rs (see UPSTREAM.md there).
ARG XNGIN_REF=6490d14ff22872f0b90574897dda9bfe7dfa9a03
# The directives that backend/app/services/angie.py writes depend on this one.
ARG RECODE_REF=2723937aec28359d5d924910add90efd87a313b8

# ----------------------------------------------------------------- AWS-LC --
FROM golang:1.27-trixie AS awslc
ARG AWSLC_TAG
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake ninja-build perl clang ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
# AWSLC_TAG=latest resolves the newest vN.N.N release tag (same logic as
# xngin's test/awslc/build.sh). v1.58.0 is the hard floor: earlier tags
# either fail to compile or silently stub TLS fingerprinting.
RUN set -e; tag="$AWSLC_TAG"; \
    if [ "$tag" = "latest" ]; then \
        tag=$(git ls-remote --tags https://github.com/aws/aws-lc.git 'refs/tags/v[0-9]*' \
              | awk -F/ '{print $3}' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' \
              | sort -V | tail -1); \
    fi; \
    echo "$tag" > /awslc-tag; \
    curl -fsSL "https://github.com/aws/aws-lc/archive/refs/tags/${tag}.tar.gz" | tar -xz; \
    cmake -S "aws-lc-${tag#v}" -B aws-lc-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
        -DCMAKE_INSTALL_PREFIX=/awslc-install; \
    cmake --build aws-lc-build --target install -j"$(nproc)"

# ---------------------------------------------------------- module sources --
FROM debian:trixie-slim AS modsrc
ARG XNGIN_REF
RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /modsrc
# xngin: full clone then checkout so a branch, tag or SHA all work.
RUN git clone https://github.com/ne4u/nginx-xngin xngin \
    && git -C xngin checkout "${XNGIN_REF}"
# Third-party modules — pinned to known-good refs.
RUN git clone --depth 1 --recursive https://github.com/google/ngx_brotli ngx_brotli \
 && git clone --depth 1 https://github.com/tokers/zstd-nginx-module zstd-nginx-module \
 && git clone --depth 1 https://github.com/leev/ngx_http_geoip2_module ngx_http_geoip2_module \
 && git clone --depth 1 https://github.com/openresty/headers-more-nginx-module headers-more-nginx-module \
 && git clone --depth 1 --branch 1.9.3 https://github.com/limithit/ngx_dynamic_limit_req_module ngx_dynamic_limit_req_module \
    || git clone --depth 1 https://github.com/limithit/ngx_dynamic_limit_req_module ngx_dynamic_limit_req_module \
 && git clone --depth 1 https://github.com/nginx-modules/ngx_cache_purge ngx_cache_purge

# --------------------------------------------------------------- Angie build --
FROM debian:trixie-slim AS angie-build
ARG ANGIE_VERSION
RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential curl ca-certificates patch \
        libpcre2-dev zlib1g-dev libgd-dev libmaxminddb-dev \
        libbrotli-dev libzstd-dev libhiredis-dev libxml2-dev libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=awslc /awslc-install /opt/awslc
COPY --from=awslc /awslc-tag /awslc-tag
COPY --from=modsrc /modsrc /modsrc
WORKDIR /build
RUN curl -fsSL "https://download.angie.software/files/angie-${ANGIE_VERSION}.tar.gz" | tar -xz
WORKDIR /build/angie-${ANGIE_VERSION}
# AWS-LC support: merged upstream in nginx 1.29.2; Angie 1.12.x tracks the
# 1.3x line so detection should already be present. If a future/pinned Angie
# lacks it, apply AWS-LC's maintained nginx patch instead of failing.
RUN set -e; \
    if ! grep -Rqs "AWSLC\|AWS-LC" auto/lib 2>/dev/null; then \
        echo "== no AWS-LC detection in auto/lib — applying aws-lc-nginx.patch"; \
        curl -fsSL https://raw.githubusercontent.com/aws/aws-lc/main/tests/ci/integration/nginx_patch/aws-lc-nginx.patch \
            -o /tmp/awslc-nginx.patch; \
        patch -p1 < /tmp/awslc-nginx.patch; \
    else \
        echo "== AWS-LC detection present in auto/lib"; \
    fi
# zstd-nginx-module's auto-discovery prefers -l:libzstd.a and only falls back
# to the shared lib when the static feature test fails; Debian ships a non-PIC
# archive, which links the test binary fine but can't go into a .so. Removing
# the archive forces the dynamic path (libzstd1 is a runtime dep).
RUN rm -f /usr/lib/*/libzstd.a /usr/lib/libzstd.a
# Configure mirrors the documented xngin/AWS-LC recipe: static .a paths in
# ld-opt PLUS -L so the openssl feature check can't resolve a system libssl.
RUN ./configure \
        --prefix=/usr/share/angie \
        --sbin-path=/usr/sbin/angie \
        --modules-path=/usr/lib/angie/modules \
        --conf-path=/etc/angie/angie.conf \
        --error-log-path=/var/log/angie/error.log \
        --http-log-path=/var/log/angie/access.log \
        --pid-path=/run/angie.pid \
        --lock-path=/run/angie.lock \
        --user=angie --group=angie \
        --http-client-body-temp-path=/var/cache/angie/client_temp \
        --http-proxy-temp-path=/var/cache/angie/proxy_temp \
        --http-fastcgi-temp-path=/var/cache/angie/fastcgi_temp \
        --http-uwsgi-temp-path=/var/cache/angie/uwsgi_temp \
        --http-scgi-temp-path=/var/cache/angie/scgi_temp \
        --with-compat --with-file-aio --with-threads --with-debug \
        --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
        --with-http_realip_module --with-http_addition_module \
        --with-http_sub_module --with-http_dav_module \
        --with-http_gunzip_module --with-http_gzip_static_module \
        --with-http_auth_request_module --with-http_stub_status_module \
        --with-http_slice_module --with-http_image_filter_module=dynamic \
        --with-http_secure_link_module \
        --with-stream --with-stream_ssl_module --with-stream_realip_module \
        --with-stream_ssl_preread_module \
        --add-dynamic-module=/modsrc/xngin/module \
        --add-dynamic-module=/modsrc/ngx_brotli \
        --add-dynamic-module=/modsrc/zstd-nginx-module \
        --add-dynamic-module=/modsrc/ngx_http_geoip2_module \
        --add-dynamic-module=/modsrc/headers-more-nginx-module \
        --add-dynamic-module=/modsrc/ngx_dynamic_limit_req_module \
        --add-dynamic-module=/modsrc/ngx_cache_purge \
        --with-cc-opt="-I/opt/awslc/include" \
        --with-ld-opt="-L/opt/awslc/lib /opt/awslc/lib/libssl.a /opt/awslc/lib/libcrypto.a" \
    && make -j"$(nproc)" && make modules && make install
# Fail the build if linkage fell back to a system OpenSSL or lost HTTP/3.
RUN /usr/sbin/angie -V 2>&1 | tee /tmp/angie-v.txt \
    && grep -iq 'AWS-LC' /tmp/angie-v.txt \
    && grep -q -- '--with-http_v3_module' /tmp/angie-v.txt \
    && ls /usr/lib/angie/modules/ngx_http_xngin_module.so

# ------------------------------------------------------------ Rust filters --
# A stage of its own, so that a new version does not compile Angie again.
FROM rust:1.100-slim-trixie AS recode
ARG RECODE_REF
RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates libclang-dev libpcre2-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*
RUN git clone https://github.com/ne4u/nginx-recode /recode \
    && git -C /recode checkout "${RECODE_REF}"
# Angie only loads a module that was built for its exact version and options.
COPY --from=angie-build /opt/awslc /opt/awslc
COPY --from=angie-build /build /build
WORKDIR /recode
RUN NGINX_BUILD_DIR="$(echo /build/angie-*/objs)" cargo build --locked --release \
    && cp target/release/libngx_http_recode_module.so /ngx_http_recode_module.so

# ------------------------------------------------------------------ runtime --
FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        libgd3 libmaxminddb0 libzstd1 libhiredis1.1.0 \
        libpcre2-8-0 zlib1g libxml2 libxslt1.1 \
        curl ca-certificates \
        python3 keepalived \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -u 101 -s /usr/sbin/nologin -d /nonexistent angie 2>/dev/null || true
COPY --from=angie-build /usr/sbin/angie /usr/sbin/angie
COPY --from=angie-build /usr/lib/angie /usr/lib/angie
COPY --from=angie-build /usr/share/angie /usr/share/angie
COPY --from=angie-build /etc/angie /etc/angie
COPY --from=recode /ngx_http_recode_module.so /usr/lib/angie/modules/
COPY --from=awslc /awslc-tag /usr/lib/angie/awslc-tag
RUN mkdir -p /var/log/angie /var/cache/angie /run/xngin /app/data \
    && chown -R angie:angie /var/log/angie /var/cache/angie
COPY angie/entrypoint.sh /entrypoint.sh
COPY angie/receiver.py /usr/local/lib/corex/receiver.py
COPY angie/keepalived_notify.sh /usr/local/bin/keepalived_notify.sh
RUN chmod +x /entrypoint.sh /usr/local/bin/keepalived_notify.sh
# Keep parity with the HAProxy image's exposed ports (stats/api on 8404).
# 9100 = remote-node receiver (dataplane-API parity for HA peers).
EXPOSE 80 443 443/udp 8404 9100
ENTRYPOINT ["/entrypoint.sh"]
CMD ["angie", "-g", "daemon off;"]
