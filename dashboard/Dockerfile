# syntax=docker/dockerfile:1.7

# The dashboard as a Node server on distroless:
#   docker buildx build --platform linux/amd64,linux/arm64 -t carrack-dashboard dashboard
#   docker run -p 3000:3000 -e CARRACK_API_URL=https://registry.example.com carrack-dashboard
#
# The server bundle is plain JavaScript, so it builds once on the build machine and each platform's image only
# copies it onto that platform's Node.
# Base images are pinned by digest; Dependabot moves the pins.
FROM --platform=$BUILDPLATFORM node:24-bookworm-slim@sha256:f3690d9da7fcdea20facb2f14f08cbd0f6e442164d8b4bae44f11e850597b48f AS build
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
