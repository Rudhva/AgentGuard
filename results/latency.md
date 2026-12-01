# Proxy latency (300 requests each: GET page, GET with query, POST 1 KB JSON)

| setup | mean ms | p50 ms | p95 ms | added vs direct (mean) | policy eval mean ms |
|---|---|---|---|---|---|
| direct (no proxy) | 0.34 | 0.28 | 0.76 | +0.00 | - |
| proxy / none | 0.55 | 0.55 | 0.61 | +0.21 | 0.001 |
| proxy / agentguard | 1.77 | 1.76 | 3.48 | +1.43 | 1.040 |
| proxy / agentguard, tainted | 1.99 | 2.04 | 3.67 | +1.65 | 1.044 |
