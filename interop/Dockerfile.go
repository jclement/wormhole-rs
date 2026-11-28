# wormhole-william, the Go implementation used by many mobile/desktop apps.
FROM golang:1.25-bookworm AS build
RUN GOBIN=/out go install github.com/psanford/wormhole-william@v1.0.8
FROM debian:bookworm-slim
COPY --from=build /out/wormhole-william /usr/local/bin/wormhole-william
WORKDIR /work
CMD ["sleep", "infinity"]
