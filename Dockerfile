# RoeShare - a single Bun process. No build step and zero runtime dependencies,
# so the image is just the Bun runtime plus the source. Data lives on a volume.
#
# Pinned to an exact version (not the floating "1-alpine" tag) plus its digest,
# resolved via `docker buildx imagetools inspect oven/bun:1-alpine` on
# 2026-11-28 (bun 1.4.5, fixes GHSA-p268-p2w7-qr8x, GHSA-cf8x-9m69-3gg3,
# GHSA-663w-cv8g-jj2p, GHSA-26q8-h657-pf84). Bump both together when upgrading.
FROM oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b

# The pinned base freezes its Alpine packages at the day it was built (busybox,
# zlib, OpenSSL, apk-tools): take the security fixes Alpine has shipped since.
RUN apk upgrade --no-cache

WORKDIR /app
ENV NODE_ENV=production \
	HOST=0.0.0.0 \
	PORT=3300 \
	DATA_DIR=/data

# App source only - there are no node_modules to install.
COPY package.json ./
COPY src ./src
COPY public ./public

RUN mkdir -p /data && chown -R bun:bun /data /app
VOLUME ["/data"]
EXPOSE 3300

# Drop root: run as the non-root bun user (uid 1000) shipped by the base image.
USER bun

# Uses the unauthenticated /health endpoint.
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
	CMD wget -q -O /dev/null http://127.0.0.1:3300/health || exit 1

CMD ["bun", "run", "src/server.js"]
