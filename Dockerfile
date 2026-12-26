# TipUI lite for Railway free plan: panel (prebuilt dist) + Xray.
# Psiphon binary is included but OFF by default (TIPUI_LITE_PSIPHON=1 to enable).
# UDP and other cores are intentionally absent; no npm build.
FROM node:22-bookworm-slim AS xray
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/* \
 && case "$TARGETARCH" in \
      amd64) ASSET="Xray-linux-64.zip"; SHA="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82" ;; \
      arm64) ASSET="Xray-linux-arm64-v8a.zip"; SHA="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be" ;; \
      *) echo "unsupported arch $TARGETARCH" >&2; exit 1 ;; \
    esac \
 && curl -fsSL -o /tmp/xray.zip "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/${ASSET}" \
 && echo "${SHA}  /tmp/xray.zip" | sha256sum -c - \
 && unzip -q /tmp/xray.zip -d /opt/xray && chmod +x /opt/xray/xray \
 && rm -f /opt/xray/geosite.dat

FROM node:22-bookworm-slim AS psiphon
ARG TARGETARCH=amd64
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/* \
 && case "$TARGETARCH" in amd64) ;; *) echo "Psiphon lite binary pinned for amd64 only (Railway)" >&2; exit 1 ;; esac \
 && curl -fsSL -o /usr/local/bin/psiphon-tunnel-core "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/5ef8dc79dc7cb19b0db998bbe6c595e856f49439/linux/psiphon-tunnel-core-x86_64" \
 && echo "1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb  /usr/local/bin/psiphon-tunnel-core" | sha256sum -c - \
 && chmod +x /usr/local/bin/psiphon-tunnel-core

FROM node:22-bookworm-slim
ENV NODE_ENV=production \
    TIPUI_LITE=railway \
    TIPUI_LITE_PORT=8443 \
    TIPUI_LITE_PSIPHON=0 \
    NODE_OPTIONS=--max-old-space-size=256 \
    DATA_DIR=/data \
    PANEL_BIND=0.0.0.0 \
    XRAY_BINARY=/opt/xray/xray \
    XRAY_LOCATION_ASSET=/opt/xray
WORKDIR /app
COPY --from=xray /opt/xray /opt/xray
COPY --from=psiphon /usr/local/bin/psiphon-tunnel-core /usr/local/bin/psiphon-tunnel-core
COPY dist ./dist
COPY package.json ./package.json
RUN mkdir -p /data
# Railway injects PORT for the panel HTTPS domain. The single TCP proxy
# must target TIPUI_LITE_PORT (8443); its external domain/port arrive as
# RAILWAY_TCP_PROXY_DOMAIN / RAILWAY_TCP_PROXY_PORT for subscriptions.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/api/system-info').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "dist/server.cjs"]
