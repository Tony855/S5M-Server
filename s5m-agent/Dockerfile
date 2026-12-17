# syntax=docker/dockerfile:1
# Generic Linux variant: S5M Agent + Mihomo, without SmartDNS.
# Official Docker Library multi-architecture manifest-list digest.
ARG ALPINE_IMAGE=alpine:3.24@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG MIHOMO_VERSION=v1.19.31
ARG S6_OVERLAY_VERSION=3.2.3.2
# SHA-256 asset digests from the official s6-overlay v3.2.3.2 GitHub release API.
ARG S6_OVERLAY_NOARCH_SHA256=5379750ed30a84bbd2e2dd74847ba6b5bd29cd0b2e3ea2ec58049b57eb2eda12
ARG S6_OVERLAY_AMD64_SHA256=e6befcc96a437a3831386ecfc51808c5d3e939dc5fe3c02ae9284599e8aa2408
ARG S6_OVERLAY_ARM64_SHA256=b17f17a82e7a515c682a91edaf2ffdabb73f891981b6c1fd712115693a2f8b4c
# SHA-256 digests published by the official MetaCubeX/mihomo v1.19.31 release.
ARG MIHOMO_AMD64_SHA256=04cf9f09671704f839ddbee2e93069dc831a4123a75281e725d1d96ab9ac1afc
ARG MIHOMO_ARM64_SHA256=9e0f11afbf38426b8bd88fdc594678f8161c57eccb4e1b77acb12b493904f1d4

FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS agent-builder
ARG TARGETOS
ARG TARGETARCH
RUN apk add --no-cache go git
WORKDIR /src
COPY s5m-agent/go.mod s5m-agent/go.sum ./
RUN go mod download
# The Agent is a multi-file Go package; copy all source files, not only main.go.
# This compiles the strict per-client ingress contract reader and transaction checks;
# host-side network/firewall provisioning remains a separate, opt-in host service.
COPY s5m-agent/*.go ./
COPY s5m-agent/mmdbverify/ ./mmdbverify/
RUN mkdir -p /out && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w -X main.agentSupportsSmartDNS=false" -o /out/s5m-agent .

RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/mmdb-verify-target ./mmdbverify \
    && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/mmdb-verify-build ./mmdbverify

FROM ${ALPINE_IMAGE} AS mihomo-fetch
ARG TARGETARCH
ARG MIHOMO_VERSION
ARG MIHOMO_AMD64_SHA256
ARG MIHOMO_ARM64_SHA256
RUN apk add --no-cache ca-certificates curl gzip python3
COPY scripts/lib/https-allowlist-download.py /usr/local/bin/https-allowlist-download.py
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) asset="mihomo-linux-amd64-compatible-${MIHOMO_VERSION}.gz"; expected_sha256="${MIHOMO_AMD64_SHA256}" ;; \
      arm64) asset="mihomo-linux-arm64-${MIHOMO_VERSION}.gz"; expected_sha256="${MIHOMO_ARM64_SHA256}" ;; \
      *) echo "Unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    python3 /usr/local/bin/https-allowlist-download.py \
      --url "https://github.com/MetaCubeX/mihomo/releases/download/${MIHOMO_VERSION}/${asset}" \
      --output /tmp/mihomo.gz --sha256 "${expected_sha256}" \
      --allowed-host github.com \
      --allowed-host release-assets.githubusercontent.com \
      --allowed-host objects.githubusercontent.com; \
    gzip -dc /tmp/mihomo.gz > /usr/local/bin/mihomo; \
    chmod 0755 /usr/local/bin/mihomo; \
    /usr/local/bin/mihomo -v

FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS mmdb-fetch
RUN apk add --no-cache ca-certificates python3
COPY scripts/lib/https-allowlist-download.py /usr/local/bin/https-allowlist-download.py
COPY --from=agent-builder /out/mmdb-verify-build /usr/local/bin/mmdb-verify
RUN set -eux; \
    mkdir -p /out; \
    for attempt in 1 2 3; do \
      if python3 /usr/local/bin/https-allowlist-download.py \
        --url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/f378ba89c314450fab523fbe913850b54902d8ab/country.mmdb" \
        --output /out/Country.mmdb \
        --sha256 "4d6e48b9e08fc4e7c5caa7dcda5f12d56648e515dcfc9303954b27c28963dfd9" \
        --max-bytes 16777216 \
        --allowed-host raw.githubusercontent.com; then \
        break; \
      fi; \
      if [ "$attempt" -eq 3 ]; then echo "S5M_MMDB_STATE=download_failed source_commit=f378ba89c314450fab523fbe913850b54902d8ab" >&2; exit 1; fi; \
      sleep "$attempt"; \
    done; \
    test -s /out/Country.mmdb || { echo "S5M_MMDB_STATE=download_failed source_commit=f378ba89c314450fab523fbe913850b54902d8ab" >&2; exit 1; }; \
    /usr/local/bin/mmdb-verify /out/Country.mmdb

# GeoSite is commit-pinned and SHA-256 verified at image build time.
# The upstream commit is unsigned; this digest pins bytes, not publisher identity.
FROM --platform=$BUILDPLATFORM ${ALPINE_IMAGE} AS geosite-fetch
ARG GEOSITE_COMMIT=58e9d88210c19388870c70ec83ca00980492761e
ARG GEOSITE_SHA256=346e6ea9fe56ad1d72d5b1b9a91cd849fdfae705c09c4c2619e283d53e7fbf4d
RUN apk add --no-cache ca-certificates python3
COPY scripts/lib/https-allowlist-download.py /usr/local/bin/https-allowlist-download.py
RUN set -eux; \
    mkdir -p /out; \
    python3 /usr/local/bin/https-allowlist-download.py \
      --url "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/${GEOSITE_COMMIT}/geosite.dat" \
      --output /out/GeoSite.dat --sha256 "${GEOSITE_SHA256}" \
      --max-bytes 16777216 --allowed-host raw.githubusercontent.com; \
    test -s /out/GeoSite.dat

FROM ${ALPINE_IMAGE} AS s6-overlay-fetch
ARG TARGETARCH
ARG S6_OVERLAY_VERSION
ARG S6_OVERLAY_NOARCH_SHA256
ARG S6_OVERLAY_AMD64_SHA256
ARG S6_OVERLAY_ARM64_SHA256
RUN apk add --no-cache ca-certificates python3 xz
COPY scripts/lib/https-allowlist-download.py /usr/local/bin/https-allowlist-download.py
RUN set -eux; \
    case "${TARGETARCH}" in \
      amd64) s6_arch="x86_64"; expected_s6_sha256="${S6_OVERLAY_AMD64_SHA256}" ;; \
      arm64) s6_arch="aarch64"; expected_s6_sha256="${S6_OVERLAY_ARM64_SHA256}" ;; \
      *) echo "Unsupported architecture for s6-overlay: ${TARGETARCH}" >&2; exit 1 ;; \
    esac; \
    mkdir -p /out; \
    base="https://github.com/just-containers/s6-overlay/releases/download/v${S6_OVERLAY_VERSION}"; \
    python3 /usr/local/bin/https-allowlist-download.py \
      --url "${base}/s6-overlay-noarch.tar.xz" \
      --output /tmp/s6-overlay-noarch.tar.xz --sha256 "${S6_OVERLAY_NOARCH_SHA256}" \
      --allowed-host github.com \
      --allowed-host release-assets.githubusercontent.com \
      --allowed-host objects.githubusercontent.com; \
    python3 /usr/local/bin/https-allowlist-download.py \
      --url "${base}/s6-overlay-${s6_arch}.tar.xz" \
      --output /tmp/s6-overlay-${s6_arch}.tar.xz --sha256 "${expected_s6_sha256}" \
      --allowed-host github.com \
      --allowed-host release-assets.githubusercontent.com \
      --allowed-host objects.githubusercontent.com; \
    tar -Jxpf /tmp/s6-overlay-noarch.tar.xz -C /out; \
    tar -Jxpf /tmp/s6-overlay-${s6_arch}.tar.xz -C /out

FROM ${ALPINE_IMAGE} AS runtime
LABEL org.opencontainers.image.title="S5M Agent without SmartDNS" \
      org.opencontainers.image.description="Generic Linux S5M Agent and Mihomo container image without SmartDNS" \
      org.opencontainers.image.source="https://github.com/Tony855/S5M-Server"
RUN apk add --no-cache ca-certificates tzdata bind-tools \
    && addgroup -S s5m && adduser -S -D -H -G s5m s5m \
    && mkdir -p /data /app
COPY --from=s6-overlay-fetch /out/ /
WORKDIR /app
COPY --from=agent-builder /out/s5m-agent /app/s5m-agent
COPY --from=agent-builder /out/mmdb-verify-target /usr/local/bin/mmdb-verify
COPY --from=mihomo-fetch /usr/local/bin/mihomo /usr/local/bin/mihomo
COPY --from=mmdb-fetch /out/Country.mmdb /app/Country.mmdb
COPY --from=geosite-fetch /out/GeoSite.dat /app/GeoSite.dat
COPY s5m-agent/index.html /app/index.html
COPY s5m-agent/healthcheck-no-smartdns.sh /healthcheck.sh
COPY s5m-agent/default-config-no-smartdns.yaml /app/default-config.yaml
COPY s5m-agent/cont-init.d/10-mihomo-config /etc/cont-init.d/10-mihomo-config
COPY s5m-agent/cont-init.d/15-no-smartdns-migrate /etc/cont-init.d/15-no-smartdns-migrate
COPY s5m-agent/cont-init.d/17-geosite-bootstrap /etc/cont-init.d/17-geosite-bootstrap
COPY s5m-agent/cont-init.d/18-mmdb-bootstrap /etc/cont-init.d/18-mmdb-bootstrap
COPY s5m-agent/services/ /etc/s6-overlay/s6-rc.d/
RUN chmod 0755 /healthcheck.sh /etc/cont-init.d/10-mihomo-config /etc/cont-init.d/15-no-smartdns-migrate /etc/cont-init.d/18-mmdb-bootstrap /etc/cont-init.d/17-geosite-bootstrap \
    /etc/s6-overlay/s6-rc.d/mihomo/run \
    /etc/s6-overlay/s6-rc.d/agent/run \
    && chmod 0644 /etc/s6-overlay/s6-rc.d/mihomo/type \
    /etc/s6-overlay/s6-rc.d/agent/type
ENV S6_KEEP_ENV=1 \
    S6_CMD_WAIT_FOR_SERVICES=1 \
    S6_SERVICES_GRACETIME=15000 \
    S6_KILL_FINISH_MAXTIME=5000 \
    S5M_AGENT_PORT=80 \
    MIHOMO_HOME=/data \
    MIHOMO_API=127.0.0.1:8088
VOLUME ["/data"]
EXPOSE 80
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 CMD ["/healthcheck.sh"]
ENTRYPOINT ["/init"]
