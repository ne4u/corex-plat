# syntax=docker/dockerfile:1
# coreX plat HAProxy data plane: HAProxy 3.5.2 + AWS-LC + haproxy-xngin + haproxy-recode.
#
# Built from source on Debian. Alpine is not used: both addons need glibc.
# xngin patches HAProxy; recode does not. Both addons are compiled into one binary.

ARG HAPROXY_VERSION=3.5.2
ARG HAPROXY_SHA256=c20a9f99784f39ca0f198df0220db84ce6be2c80bed7d4cd17c5401c8992b9ea
ARG AWSLC_TAG=v5.19.0
ARG AWSLC_SHA256=c11806b5b53c781916d31e1e966ba68ee76d5c3ec30e0b11fab25702736a2929
ARG XNGIN_REF=e3788bc81c9a435b32f0c08ddcb92cfe7ae09a2e
ARG RECODE_REF=b98abac28c70a4692ccf2c1c6695db5cbb78d42d

FROM debian:trixie-slim AS awslc
ARG AWSLC_TAG
ARG AWSLC_SHA256
RUN apt-get update && apt-get install -y --no-install-recommends \
        cmake ninja-build perl clang ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /build
RUN curl -fsSL -o aws-lc.tar.gz "https://github.com/aws/aws-lc/archive/refs/tags/${AWSLC_TAG}.tar.gz" \
    && echo "${AWSLC_SHA256}  aws-lc.tar.gz" | sha256sum -c - \
    && tar xzf aws-lc.tar.gz \
    && cmake -S aws-lc-* -B aws-lc-build -GNinja -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/opt/awslc -DCMAKE_INSTALL_LIBDIR=lib \
        -DDISABLE_GO=ON -DDISABLE_PERL=ON -DBUILD_TESTING=OFF \
    && cmake --build aws-lc-build -j"$(nproc)" \
    && cmake --install aws-lc-build

FROM debian:trixie-slim AS haproxy-build
ARG HAPROXY_VERSION
ARG HAPROXY_SHA256
ARG XNGIN_REF
ARG RECODE_REF
RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ make patch curl ca-certificates git \
        libpcre2-dev zlib1g-dev \
        libbrotli-dev libzstd-dev libwebp-dev libjpeg-dev libpng-dev libgif-dev \
    && rm -rf /var/lib/apt/lists/*
COPY --from=awslc /opt/awslc /opt/awslc
WORKDIR /build
RUN curl -fsSL -o haproxy.tar.gz "https://www.haproxy.org/download/3.5/src/haproxy-${HAPROXY_VERSION}.tar.gz" \
    && echo "${HAPROXY_SHA256}  haproxy.tar.gz" | sha256sum -c - \
    && tar xzf haproxy.tar.gz
RUN git clone https://github.com/ne4u/haproxy-xngin.git /src/xngin \
    && git -C /src/xngin checkout "${XNGIN_REF}" \
    && git clone https://github.com/ne4u/haproxy-recode.git /src/recode \
    && git -C /src/recode checkout "${RECODE_REF}"
WORKDIR /build/haproxy-${HAPROXY_VERSION}
RUN patch -p1 < /src/xngin/patches/0001-mux-record-what-a-client-sends-first.patch \
    && patch -p1 < /src/xngin/patches/0002-mux-h1-use-large-buffers-for-messages-held-in-one.patch \
    && cp -R /src/xngin/addon xngin \
    && cp -R /src/recode/addon recode \
    && make -j"$(nproc)" TARGET=linux-glibc USE_OPENSSL_AWSLC=1 USE_QUIC=1 USE_PCRE2=1 USE_ZLIB=1 USE_PROMEX=1 \
        SSL_INC=/opt/awslc/include SSL_LIB=/opt/awslc/lib \
        EXTRA_MAKE="xngin recode" \
    && make install PREFIX=/usr/local \
    && haproxy -vv | grep -q xngin \
    && haproxy -vv | grep -qi recode

FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcre2-8-0 zlib1g \
        libbrotli1 libzstd1 libwebp7 libwebpmux3 libjpeg62-turbo libpng16-16 libgif7 \
        libstdc++6 curl ca-certificates python3 socat keepalived openssl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -r -s /usr/sbin/nologin -d /nonexistent haproxy 2>/dev/null || true
COPY --from=haproxy-build /usr/local/sbin/haproxy /usr/local/sbin/haproxy
COPY haproxy/entrypoint.sh /entrypoint.sh
COPY haproxy/receiver.py /usr/local/lib/corex/receiver.py
COPY haproxy/keepalived_notify.sh /usr/local/bin/keepalived_notify.sh
COPY haproxy/acme_http01.py /usr/local/lib/corex/acme_http01.py
COPY haproxy/haproxy.cfg /usr/local/etc/haproxy/haproxy.cfg.bootstrap
RUN chmod +x /entrypoint.sh /usr/local/bin/keepalived_notify.sh \
    && mkdir -p /app/data /run/xngin /var/run
EXPOSE 80 443 443/udp 8404 9100
ENTRYPOINT ["/entrypoint.sh"]
CMD ["haproxy", "-W", "-db", "-f", "/app/data/haproxy.cfg", "-p", "/run/haproxy.pid", "-S", "/var/run/haproxy-master.sock"]
