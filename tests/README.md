# Parte 2 — Banco de ensaios (testes, métricas e comparativos)

Esta pasta contém a **componente experimental** da Parte 2: um laboratório
*headless* (sem interface gráfica), separado do lab visual, que corre o ciclo
**ataque → deteção → mitigação** de forma automática e reprodutível, e recolhe
métricas para os comparativos do relatório.

> O lab visual (contentores Kali com VNC, Ettercap e Wireshark) continua a
> existir na raiz do repositório e serve para a **demonstração do vídeo**. Este
> banco de ensaios serve para **medir** (números e gráficos).

## Arquitetura dos ensaios

Rede Docker isolada `172.23.0.0/24` com três contentores:

| Nó | IP | Papel |
|----|----|-------|
| `test-server` | 172.23.0.4 | MariaDB + detetor próprio / arpwatch (deteção e mitigação) |
| `test-attacker` | 172.23.0.2 | ataque ARP (`ataque.py`) + captura (`captura.py`, tshark) |
| `test-victim` | 172.23.0.3 | cliente SQL (`cliente.py`, carga e latência) + detetor (2.º host) |

## Como correr

```bash
cd tests

# 1. construir e arrancar os três contentores
docker compose -f compose.test.yaml up -d --build

# 2. correr a matriz de ensaios (5 repetições por omissão; pode indicar outro número)
./run_tests.sh 5

# 3. gerar tabelas e gráficos a partir dos CSV
python3 analise.py            # precisa de matplotlib e numpy no host

# 4. (opcional) demonstrar um falso positivo
./teste_falso_positivo.sh

# 5. parar tudo
docker compose -f compose.test.yaml down
```

## Cenários testados

| ID | Descrição | Defesa | Cifra |
|----|-----------|--------|-------|
| S0 | Sem ataque (referência) | — | sem TLS |
| S1 | Ataque sem defesa | — | sem TLS |
| S2 | Ataque + TLS | cifra na ligação | **TLS** |
| S3 | Ataque + ARP estático | entradas ARP fixas | sem TLS |
| S4 | Ataque + detetor v1 | detetor original (só servidor) | sem TLS |
| S5 | Ataque + detetor v2 | detetor melhorado (ambos os hosts) | sem TLS |
| S6 | Ataque + arpwatch | baseline de comparação | sem TLS |
| S7 | Ataque + tudo | v2 + TLS + ARP estático | TLS |

## Métricas recolhidas (em `resultados/`)

- **`cliente.csv`** — latência de cada consulta e se teve sucesso (perda de ligação).
- **`captura.csv`** — nº de consultas SQL legíveis capturadas pelo atacante (confidencialidade).
- **`detetor.csv`** — eventos do detetor próprio, com timestamp (tempo até detetar).
- **`arpwatch.csv`** — tempo até detetar do arpwatch (baseline).
- **`ataque_*.txt`** — instante de início de cada ataque (para calcular o tempo até detetar).
- **`resumo.csv`**, **`tabela_comparativa.md`**, **`graficos/*.png`** — produzidos pelo `analise.py`.

## Ficheiros

| Ficheiro | Função |
|----------|--------|
| `detetor_arp_v2.py` | Detetor melhorado: tabela de referência em ficheiro, deteção de MAC duplicado, registo CSV, mitigação nos dois hosts |
| `ataque.py` | Ataque ARP headless, taxa (λ) e duração configuráveis |
| `cliente.py` | Cliente de carga SQL com medição de latência (com/sem TLS) |
| `captura.py` | Conta consultas SQL legíveis com tshark |
| `arpwatch_baseline.py` | Executa o arpwatch e regista o tempo até detetar |
| `run_tests.sh` | Orquestra toda a matriz de cenários |
| `analise.py` | Gera tabelas e gráficos a partir dos CSV |
| `teste_falso_positivo.sh` | Demonstra um falso positivo (troca legítima de MAC) |
| `validacao.md` | Matriz de requisitos: esperado vs obtido |
