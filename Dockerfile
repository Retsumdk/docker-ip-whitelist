# syntax=docker/dockerfile:1

# Build the single-file bundle, then ship only that in the runtime image:
# the CLI has no runtime dependencies, so the final image is Node plus one
# script.
FROM oven/bun:1-alpine AS build

WORKDIR /src
COPY package.json bun.lock tsconfig.json ./
# `prepare` runs tsc, which needs src; the bundle step below is the build we want.
RUN bun install --frozen-lockfile --ignore-scripts
COPY src ./src
RUN bun run build:bundle

FROM node:22-alpine

# `sync` and `rollback` shell out to iptables, so the tool it drives has to be
# in the image; `plan`, `check`, `list` and `demo` never touch it.
RUN apk add --no-cache iptables \
    && addgroup -S diw \
    && adduser -S -G diw diw

COPY --from=build /src/dist/diw.mjs /usr/local/bin/diw
RUN chmod 0755 /usr/local/bin/diw

# Root by default: applying rules rewrites the host's DOCKER-USER chain, which
# needs root (or CAP_NET_ADMIN) and the host network namespace. Use
# `--user diw` with `--cap-add NET_ADMIN` when your setup allows a capability
# instead of uid 0.
ENTRYPOINT ["diw"]
CMD ["--help"]
