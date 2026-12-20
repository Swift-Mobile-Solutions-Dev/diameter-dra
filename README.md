# diameter-dra

Open-source, carrier-grade **S6a/S6d Diameter Routing Agent (DRA)** written in Go, implementing **RFC 6733** and **3GPP TS 29.272** over **multi-homed SCTP**, **TCP**, and **TLS**.

`diameter-dra` enables MNOs, MVNOs, and sponsor networks to route S6a/S6d roaming transactions by **longest-prefix IMSI** to multiple backend HSSs while preserving sponsor `Origin-Realm` / `Origin-Host` identity toward the IPX.

## Key Capabilities (v0.1 Roadmap)

- **Transport & Base Protocol (RFC 6733):** Multi-homed SCTP, TCP, and TLS transports with full peer state machine (`CER`/`CEA`, `DWR`/`DWA`, `DPR`/`DPA`).
- **S6a/S6d IMSI Routing (3GPP TS 29.272):** Longest-prefix IMSI routing for `AIR` (318), `ULR` (316), `PUR` (321), `NOR` (323), plus reverse routing for HSS-initiated `CLR` (317), `IDR` (319), `DSR` (320), and `RSR` (322).
- **Sponsor Identity & Integrity:** Hop-by-Hop ID rewriting with End-to-End ID preservation, `Route-Record` AVP appending, fail-closed peer allowlists, and `DIAMETER_UNABLE_TO_DELIVER` (3002) handling on backend outage.
- **Shared Control Plane:** Imports [`roaming-core`](https://github.com/Swift-Mobile-Solutions-Dev/roaming-core) for YAML/SQL/HTTP config hot-reload, embeddable Web Config GUI, IMSI-masked JSON logs, and Prometheus/Grafana monitoring.
- **Packaging & E2E Interop:** Distroless Docker image, hardened systemd unit, Helm chart, fuzz tests, and containerized multi-HSS E2E interop tests in CI.

## Carrier-Grade Options

Everything below is optional and off by default, so existing configs keep working unchanged. See
[`configs/example.yaml`](configs/example.yaml) for every field.

`peers` and `routes` come from the shared `roaming-core` schema, which has no transport, TLS or weight
fields. The options below therefore live under `diameter:`, keyed by the peer names from `peers`.

- **Outbound multi-homed peers (`diameter.outbound_peers`):** the DRA dials the listed peers itself.
  - `transport` is `sctp`, `tcp` or `tls`.
  - `addresses` plus `port` give the remote IPs. SCTP uses one multi-homed association (`sctp_connectx`). TCP and TLS try the addresses in order.
  - `local_addresses` binds the local IPs of an SCTP association (`sctp_bindx`).
  - TLS clients take `server_name`, an mTLS `cert_file`/`key_file` and a `ca_file`.
  - Peers are added, removed or restarted on config hot-reload. Unchanged peers keep their connection. Failed dials back off exponentially.
- **Active-active load sharing (`diameter.routing.weights`):** a peer-name to weight map.
  - Equal-priority route targets in a group share load by weighted round-robin, once any of them has a weight.
  - A weight of `0` keeps a peer on standby inside its tier.
  - Lower-priority tiers remain failover targets.
  - Without weights, ordered failover is unchanged.
- **Answer/timeout reroute (`attempt_timeout`, `max_attempts`):** a request is retried on the next healthy candidate when the upstream peer:
  - answers `3002` or `3004`,
  - drops its connection while the request is pending, or
  - does not answer within `attempt_timeout` (default `transaction_ttl/3`).

  Attempts are bounded by `max_attempts` (default 3), candidates are never repeated, and the overall `transaction_ttl` always applies. If no candidate is left, the upstream error is relayed, or `3002` if the connection was lost.
- **DOIC, RFC 7683 (`diameter.routing.overload`):** the loss algorithm.
  - `OC-Supported-Features` is advertised upstream. It is also advertised in answers to ingress peers that advertised it.
  - Upstream `OC-OLR` reports are tracked per peer and per realm. Sequence numbers must increase and validity is honoured.
  - A peer reporting N% reduction is skipped for N% of requests. Traffic goes to other peers of the group, or is refused with `3004` when none remain.
  - When pending-table utilisation reaches `report_threshold`, answers to DOIC-capable ingress peers carry the DRA's own `OC-OLR`. The end of the overload is announced with validity `0`.
  - Metrics: `diameter_dra_events_total{event="doic_*"}`, `diameter_dra_doic_reduction_percent` and `diameter_dra_doic_local_overloaded`.
- **Graceful drain (`diameter.drain_timeout`, default `10s`):** on `SIGTERM`/`SIGINT` the DRA:
  1. fails `/readyz`;
  2. refuses new requests with `3004` while in-flight answers are still relayed;
  3. waits for the pending table to empty or the timeout to pass;
  4. sends `DPR` (`REBOOTING`, or `BUSY` if transactions had to be abandoned) and waits boundedly for `DPA`;
  5. exits.

  A second signal exits immediately.
- **TLS/mTLS hot-reload:** the server certificate, key and client CA (`diameter.tls`), and outbound client material, are re-read when the files change or on `SIGHUP`. New handshakes use the new material and existing connections are untouched. A bad PEM keeps the previous material and logs an error.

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
