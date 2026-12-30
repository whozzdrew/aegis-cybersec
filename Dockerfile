# Two images from one file:
#   docker build --target prober -t aegis-prober .
#   docker build --target server -t aegis-server .

FROM golang:1.25-bookworm AS prober-build
WORKDIR /src
COPY prober/ ./
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /prober .

# Nothing but a static binary and the certificate authorities it validates against.
FROM scratch AS prober
COPY --from=prober-build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=prober-build /prober /prober
USER 65532:65532
ENV PROBER_HOST=0.0.0.0 PROBER_PORT=8090
EXPOSE 8090
HEALTHCHECK --interval=10s --timeout=5s --start-period=5s CMD ["/prober", "healthcheck"]
ENTRYPOINT ["/prober"]

FROM node:22-bookworm-slim AS server-build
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
