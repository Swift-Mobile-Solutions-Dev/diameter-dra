# diameter-dra

Open-source, carrier-grade **S6a/S6d Diameter Routing Agent (DRA)** written in Go, implementing **RFC 6733** and **3GPP TS 29.272** over **multi-homed SCTP**, **TCP**, and **TLS**.

`diameter-dra` enables MNOs, MVNOs, and sponsor networks to route S6a/S6d roaming transactions by **longest-prefix IMSI** to multiple backend HSSs while preserving sponsor `Origin-Realm` / `Origin-Host` identity toward the IPX.

## Key Capabilities (v0.1 Roadmap)

- **Transport & Base Protocol (RFC 6733):** Multi-homed SCTP, TCP, and TLS transports with full peer state machine (`CER`/`CEA`, `DWR`/`DWA`, `DPR`/`DPA`).
- **S6a/S6d IMSI Routing (3GPP TS 29.272):** Longest-prefix IMSI routing for `AIR` (318), `ULR` (316), `PUR` (321), `NOR` (323), plus reverse routing for HSS-initiated `CLR` (317), `IDR` (319), `DSR` (320), and `RSR` (322).
- **Sponsor Identity & Integrity:** Hop-by-Hop ID rewriting with End-to-End ID preservation, `Route-Record` AVP appending, fail-closed peer allowlists, and `DIAMETER_UNABLE_TO_DELIVER` (3002) handling on backend outage.
- **Shared Control Plane:** Imports [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for YAML/SQL/HTTP config hot-reload, embeddable Web Config GUI, IMSI-masked JSON logs, and Prometheus/Grafana monitoring.
- **Packaging & E2E Interop:** Distroless Docker image, hardened systemd unit, Helm chart, fuzz tests, and containerized multi-HSS E2E interop tests in CI.

## Packaging & Testing

- **Docker:** `docker build -t diameter-dra .` (distroless, non-root, `CGO_ENABLED=0`).
- **systemd:** `packaging/systemd/diameter-dra.service` (hardened, `SIGHUP` reload).
- **Helm:** `helm install dra deploy/helm/diameter-dra` (Deployment, Service, ConfigMap, optional ServiceMonitor).
- **E2E interop suite:** `go test ./test/e2e/...` runs MME ↔ DRA ↔ HSS-A/HSS-B scenarios against the
  built binary; set `DRA_E2E_IMAGE=diameter-dra:e2e` to run them against a container image.

## Suite Repositories

- [`gtp-proxy`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy) — S8 GTPv2-C & GTPv1-U Roaming Proxy
- [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) — Shared Control-Plane, Web GUI & Monitoring Module
- [`diameter-dra`](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra) *(this repository)* — S6a/S6d Diameter Routing Agent
- [`ss7-stp`](https://github.com/Swift-Mobile-Solutions-Dev/ss7-stp) — SS7 SIGTRAN (`M3UA`/`SCCP`/`TCAP`/`MAP`) STP & MAP Router

## Roadmap & Architecture

See the suite roadmap in [`gtp-proxy/docs/PLAN.md`](https://github.com/Swift-Mobile-Solutions-Dev/gtp-proxy/blob/main/docs/PLAN.md) and this repository's [Issues](https://github.com/Swift-Mobile-Solutions-Dev/diameter-dra/issues).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
