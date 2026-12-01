# Proxy latency (300 requests each: GET page, GET with query, POST 1 KB JSON)

| setup | mean ms | p50 ms | p95 ms | added vs direct (mean) | policy eval mean ms |
|---|---|---|---|---|---|
| direct (no proxy) | 0.72 | 0.67 | 0.98 | +0.00 | - |
| proxy / none | 1.41 | 1.39 | 1.70 | +0.69 | 0.005 |
| proxy / agentguard | 3.50 | 3.65 | 6.28 | +2.77 | 1.934 |
| proxy / agentguard, tainted | 3.61 | 3.66 | 6.79 | +2.89 | 1.994 |
