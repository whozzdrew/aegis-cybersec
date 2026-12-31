# Two images from one file:
#   docker build --target prober -t aegis-prober .
#   docker build --target server -t aegis-server .

# Builds run on the machine doing the building and cross-compile to the
# target, so an arm64 image costs no emulation.
FROM --platform=$BUILDPLATFORM golang:1.25-bookworm AS prober-build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY prober/ ./
RUN CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w" -o /prober .

# Nothing but a static binary and the certificate authorities it validates against.
FROM scratch AS prober
COPY --from=prober-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=prober-build /prober /prober
USER 65532:65532
ENV PROBER_HOST=0.0.0.0 PROBER_PORT=8090
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s CMD ["/prober", "healthcheck"]
ENTRYPOINT ["/prober"]

# Also the build platform: the output is JavaScript, and none of the runtime
# dependencies carry native binaries.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS server-build
RUN corepack enable pnpm
WORKDIR /src
# Manifests first, so that dependencies are cached until one of them changes.
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
COPY packages/core/package.json packages/core/
COPY packages/cli/package.json packages/cli/
RUN pnpm install --frozen-lockfile
COPY tsconfig.base.json ./
COPY apps/ apps/
COPY packages/ packages/
RUN pnpm --filter "./apps/*" build \
 && pnpm --filter @aegis/server deploy --prod --legacy /deploy

# The lab and its seeding script, for `compose.demo.yaml` only. It runs the
# TypeScript sources directly, so it carries the toolchain the other images
# deliberately leave out. It serves a made-up domain on its own network and
# is never part of a real deployment.
FROM --platform=$BUILDPLATFORM node:22-bookworm-slim AS lab
RUN corepack enable pnpm
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY apps/server/package.json apps/server/
COPY apps/web/package.json apps/web/
COPY packages/core/package.json packages/core/
COPY packages/cli/package.json packages/cli/
RUN pnpm install --frozen-lockfile
COPY tsconfig.base.json ./
COPY packages/ packages/
COPY lab/ lab/
COPY scripts/ scripts/
ENV LAB_HOST=0.0.0.0
EXPOSE 5354/udp 5354/tcp 18080 18443 18099
CMD ["pnpm", "exec", "tsx", "lab/main.ts"]

# API and worker share this image. Compose chooses which one runs.
FROM node:22-bookworm-slim AS server
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080
WORKDIR /app/apps/server
COPY --from=server-build /deploy/node_modules node_modules
COPY --from=server-build /src/apps/server/package.json ./
COPY --from=server-build /src/apps/server/dist dist
COPY --from=server-build /src/apps/server/migrations migrations
COPY --from=server-build /src/apps/web/dist /app/apps/web/dist
USER node
EXPOSE 8080
CMD ["node", "--enable-source-maps", "dist/api.js"]
