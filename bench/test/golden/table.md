#### v4 sign — latency at concurrency 1 — 256 B (warm)

_test-env — v4 sign, tier T2, key tier default, latency, concurrency 1, payload 256 B, warm; unit us/op; n is the measured sample count per participant._

| Participant | Version | Blocks | Samples | Median | Mean | p50 | p90 | p95 | p99 | Max | CV | 95% CI | Unstable |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- | ---: |
| panva/paseto (archived reference) | 4.0.1 | 4 | 512 | 31.5 | 32.25 | 31.5 | 36.2 | 39.4 | 46.8 | 55 | 0.121 | 30.7–32.4 (single-replica fallback) | 0 |
| paseto-wasm | 2.1.0 | 4 | 1024 | 12.5 | 12.75 | 12.5 | 14.1 | 15.25 | 18.4 | 22 | 0.083 | 12.1–12.9 (hierarchical) | 0 |
