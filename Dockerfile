# syntax=docker/dockerfile:1

# ---- build stage -----------------------------------------------------------
FROM golang:1.23-bookworm AS build
WORKDIR /src

COPY go.mod go.sum ./
RUN go mod download

COPY . .
ARG VERSION=dev
ARG REVISION=unknown
ENV CGO_ENABLED=0
RUN go build -trimpath -ldflags="-s -w" -o /out/diameter-dra ./cmd/diameter-dra \
 && /out/diameter-dra -validate -config packaging/docker/config.yaml

# ---- runtime stage ---------------------------------------------------------
FROM gcr.io/distroless/static-debian12:nonroot

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="diameter-dra" \
      org.opencontainers.image.description="Carrier-grade S6a/S6d Diameter Routing Agent" \
      org.opencontainers.image.source="https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY --from=build /out/diameter-dra /usr/local/bin/diameter-dra
COPY --from=build --chown=65532:65532 /src/packaging/docker/config.yaml /etc/diameter-dra/config.yaml

# 3868: Diameter (TCP/SCTP), 9090: admin (/healthz /readyz /metrics).
EXPOSE 3868 9090
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/diameter-dra"]
CMD ["-config", "/etc/diameter-dra/config.yaml"]
