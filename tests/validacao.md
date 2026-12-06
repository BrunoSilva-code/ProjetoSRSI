# Validação do protótipo — requisitos vs. resultados

Lista de requisitos do protótipo, com o resultado **esperado** (critério de
aceitação) e o resultado **obtido** nos ensaios reais executados com
`./run_tests.sh 3`, `./teste_falso_positivo.sh` e `python3 analise.py`
(ver `resultados/resumo.csv` e `resultados/tabela_comparativa.md`).

| # | Requisito | Como se verifica | Resultado esperado | Obtido | Estado |
|---|---|---|---|---|---|
| R1 | O ataque ARP coloca o atacante no meio e expõe o SQL em claro | Cenário `S1_sem_defesa` (`captura.csv`) | Consultas SQL legíveis > 0 | **12,0/12 queries legíveis** (média de 354 pacotes/ensaio; `SELECT * FROM clientes`) | **Aprovado** |
| R2 | O TLS neutraliza a fuga de dados mesmo com o atacante no meio | Cenário `S2_tls` (`captura.csv`) | Consultas SQL legíveis = 0 | **0 queries legíveis** (apesar de 552 pacotes/ensaio intercetados); latência 12,3 ± 0,6 ms; 100% sucesso | **Aprovado** |
| R3 | As entradas ARP estáticas impedem o envenenamento | Cenário `S3_arp_estatico` | SQL legível = 0 e sucesso ≈ 100% | **0 pacotes desviados**, 0 queries legíveis, latência 6,4 ± 0,5 ms, **100% sucesso** | **Aprovado** |
| R4 | O detetor próprio deteta o ataque de forma consistente | Cenários `S4`, `S5`, `S7` (`detetor.csv` / logs v1) | Alerta gerado em todas as repetições | **3/3 deteções (100%)** em `S4` (23 ± 4 ms), `S5` (31 ± 6 ms) e `S7` (26 ± 4 ms) | **Aprovado** |
| R5 | O detetor v2 deteta mesmo com o ataque já a decorrer (tabela `--ref`) | Teste `R5_ataque_previo` (`r5_previo.csv`) | v2 deteta; v1 falha (*first-seen*) | **v1 falhou (`0`)**; **v2 detetou (`1`) em 0,259 s** | **Aprovado** |
| R6 | A mitigação automática bloqueia o atacante e trava a fuga SQL | Cenários `S4` e `S5` (`captura.csv` + `detetor.csv`) | Regra `nftables` criada; 0 SQL legível | **0 queries legíveis** em `S4` e `S5`; bloqueio `nftables` (`inet` + `arp`) + reposição ARP | **Aprovado** |
| R7 | A mitigação nos dois hosts elimina a quebra de disponibilidade | `S4` (1 host) vs `S5` (2 hosts) (`cliente.csv` + `detetor.csv`) | Mitigação nos 2 hosts; disponibilidade recuperada | `S4` (1 host): **33,3% sucesso**; `S5` (2 hosts): **100,0% sucesso** e latência 6,6 ± 0,5 ms | **Aprovado** |
| R8 | Comparação com ferramenta de referência (`arpwatch`) | Cenário `S6_arpwatch` (`arpwatch.csv` + `captura.csv`) | `arpwatch` deteta mas não mitiga | **3/3 deteções** (168 ± 38 ms), mas **12,0/12 queries legíveis** expostas (sem mitigação) | **Aprovado** |
| R9 | Tempo até deteção ≤ `arpwatch` e dentro do limite $1/\lambda$ | `analise.py` + `lambda.csv` ($\lambda \in \{0.5, 1, 2, 4\}$) | Detetor próprio ≤ `arpwatch` e $T_{\text{det}} \le 1/\lambda$ | **v2: 31 ± 6 ms** vs **`arpwatch`: 168 ± 38 ms** (~5,4× mais rápido); todos os $\lambda$ abaixo de $1/\lambda$ (26–34 ms) | **Aprovado** |
| R10 | Falsos positivos em trocas legítimas de MAC | `teste_falso_positivo.sh` (`falso_positivo.csv`) | Alerta gerado sem ataque (limitação conhecida) | **`alerta_mac_mudou`** gerado para `172.23.0.3` (`96:e6:7d:39:69:04` → `02:42:ac:17:00:99`) sem atacante | **Aprovado** |
| R11 | Ambiente isolado e reprodutível | `docker compose` + `run_tests.sh` + `reset_node.sh` | Corre de raiz de forma determinística | 100% reprodutível em 3 contentores (`172.23.0.0/24`) com limpeza integral entre ensaios | **Aprovado** |

## Comparação funcional: detetor v1 vs detetor v2 vs arpwatch

| Capacidade | Detetor v1 (`server/detetor_arp.py`) | Detetor v2 (`tests/detetor_arp_v2.py`) | `arpwatch` (baseline) |
|------------|:---:|:---:|:---:|
| Deteta IP que muda de MAC | Sim | Sim | Sim |
| Deteta mesmo MAC em vários IP | Não | **Sim** | Parcial |
| Referência fiável se o ataque já decorre (R5) | Não (*first-seen*) | **Sim (`--ref`)** | Não |
| Regista métricas estruturadas (CSV c/ cenário/rep) | Não | **Sim** | Só log |
| Mitiga automaticamente (`nftables` `inet` + `arp`) | Só `inet`, só servidor (33,3% disp.) | **Ambos os hosts, `inet`+`arp` (100% disp.)** | **Não** (12/12 SQL exposto) |
| Repõe a entrada ARP correta | Dinâmica (re-envenenável) | **Permanente (`nud permanent`)** | Não |
| Tempo médio até deteção ($\lambda = 4$ pkt/s) | 23 ± 4 ms | **31 ± 6 ms** | 168 ± 38 ms |
