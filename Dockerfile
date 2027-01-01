# syntax=docker/dockerfile:1
# Multi-arch: docker buildx build --platform linux/amd64,linux/arm64 -t ghcr.io/davidolrik/garm .
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
ARG TARGETOS TARGETARCH VERSION=dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags "-s -w -X main.version=$VERSION" -o /garm ./cmd/garm
# The volumes must belong to the non-root user the image runs as.
RUN mkdir -p /out/etc/garm /out/var/lib/garm /out/run/garm && chmod 0700 /out/var/lib/garm

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /garm /usr/local/bin/garm
COPY --from=build --chown=65532:65532 /out/ /
ENV GARM_WEB_LISTEN=:8443
EXPOSE 8443 2222
VOLUME ["/etc/garm", "/var/lib/garm", "/run/garm"]
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/garm"]
CMD ["serve"]
