# syntax=docker/dockerfile:1.7

# The dashboard as a Node server on distroless:
#   docker buildx build --platform linux/amd64,linux/arm64 -t carrack-dashboard dashboard
#   docker run -p 3000:3000 -e CARRACK_API_URL=https://registry.example.com carrack-dashboard
#
# The server bundle is plain JavaScript, so it builds once on the build machine and each platform's image only
# copies it onto that platform's Node.
# Base images are pinned by digest; Dependabot moves the pins.
FROM --platform=$BUILDPLATFORM node:25-bookworm-slim@sha256:81db02c4b671288a03915da9534dbd54f96d0e7c24d80ccc54f5b36b2e684370 AS build
WORKDIR /app
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
COPY patches ./patches
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:8beef58914f2d015cc01f24e8b004761363b7613163049cb7b751eb475cfe5a7
LABEL org.opencontainers.image.source=https://github.com/willothy/carrack \
      org.opencontainers.image.description="The Carrack dashboard" \
      org.opencontainers.image.licenses=Apache-2.0
WORKDIR /app
ENV NODE_ENV=production PORT=3000
COPY --from=build /app/.output ./.output
EXPOSE 3000
CMD [".output/server/index.mjs"]
