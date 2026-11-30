# Server status

- **Timestamp:** 2026-11-30T07:31:40Z
- **Lockdown:** BREACH

## Lockdown routes

| Route | HTTP | Latency | TLS | Result |
|---|---:|---:|---|---|
| https://hub.mateflowlabs.com/god-mode-admin/GodModeAdmin.html | 0 | 10001 ms | none | BREACH: Get "https://hub.mateflowlabs.com/god-mode-admin/GodModeAdmin.html": context deadline exceeded (Client.Timeout exceeded while awaiting headers) |
| https://mateflowlabs.com/god-mode-admin/GodModeAdmin.html | 403 | 287 ms | TLS 1.3 | HOLDING |
| https://vegasdiscountdepot.com/god-mode-admin/GodModeAdmin.html | 403 | 277 ms | TLS 1.3 | HOLDING |
| https://yard.mateflowlabs.com/god-mode-admin/GodModeAdmin.html | 0 | 10000 ms | none | BREACH: Get "https://yard.mateflowlabs.com/god-mode-admin/GodModeAdmin.html": dial tcp 217.216.47.63:443: i/o timeout (Client.Timeout exceeded while awaiting headers) |
| https://dashboard.mateflowlabs.com/god-mode-admin/GodModeAdmin.html | 0 | 10001 ms | none | BREACH: Get "https://dashboard.mateflowlabs.com/god-mode-admin/GodModeAdmin.html": context deadline exceeded (Client.Timeout exceeded while awaiting headers) |
| https://mateflowlabs.com/api/v1/credentials | 403 | 287 ms | TLS 1.3 | HOLDING |
| https://vegasdiscountdepot.com/api/v1/credentials | 403 | 464 ms | TLS 1.3 | HOLDING |
| https://yard.mateflowlabs.com/api/v1/credentials | 0 | 10001 ms | none | BREACH: Get "https://yard.mateflowlabs.com/api/v1/credentials": dial tcp 217.216.47.63:443: i/o timeout (Client.Timeout exceeded while awaiting headers) |

## Public endpoints

| Route | HTTP | Latency | TLS | State |
|---|---:|---:|---|---|
| https://vegasdiscountdepot.com/ | 200 | 278 ms | TLS 1.3 | UP |
| https://vegasdiscountdepot.com/catalog.json | 200 | 537 ms | TLS 1.3 | UP |

**Catalog count:** 612
