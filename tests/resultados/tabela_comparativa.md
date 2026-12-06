| Cenario | SQL legivel? | Queries em claro (med) | Latencia OK (ms) | Sucesso (%) | Detecao proprio (s) | Detecao arpwatch (s) | Detecoes |
|---|---|---:|---:|---:|---:|---:|---:|
| Sem ataque (referencia) | NAO | 0.0 | 6.4 +/- 0.5 | 100.0 | - | - | - |
| Ataque, sem defesa | SIM | 12.0 | 6.6 +/- 0.7 | 100.0 | - | - | - |
| Ataque + TLS | NAO | 0.0 | 12.3 +/- 0.6 | 100.0 | - | - | - |
| Ataque + ARP estatico | NAO | 0.0 | 6.4 +/- 0.5 | 100.0 | - | - | - |
| Ataque + detetor v1 | NAO | 0.0 | 92.2 +/- 296.5 | 33.3 | 0.023 +/- 0.004 | - | 3/3 |
| Ataque + detetor v2 | NAO | 0.0 | 6.6 +/- 0.5 | 100.0 | 0.031 +/- 0.006 | - | 3/3 |
| Ataque + arpwatch (baseline) | SIM | 12.0 | 6.6 +/- 0.4 | 100.0 | - | 0.168 +/- 0.038 | 3/3 |
| Ataque + tudo (v2+TLS+estatico) | NAO | 0.0 | 12.3 +/- 0.8 | 100.0 | 0.026 +/- 0.004 | - | 3/3 |
