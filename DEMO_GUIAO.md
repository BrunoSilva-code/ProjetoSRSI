# Guião da Demonstração ao Vivo (5 minutos)

Este guião prepara o ambiente Docker antes da apresentação e lista os comandos
exatos para executar nos **5 minutos finais** (Slide 10).

---

## Preparação ANTES de começar a apresentação (2 minutos antes)

1. Arrancar o laboratório visual (na raiz do repositório):
   ```powershell
   docker compose up -d --build
   ```
2. Abrir no browser (lado a lado ou em separadores prontos):
   - **Atacante (`172.19.0.2`):** <http://localhost:6080/vnc.html>
   - **Vítima (`172.19.0.3`):** <http://localhost:6081/vnc.html>
3. Abrir dois terminais PowerShell no host (para o Servidor e para o Detetor v2):
   ```powershell
   # Terminal 1 — Servidor (172.19.0.4)
   docker exec -it mysql-server bash
   ```
   Confirmar que o `nftables` está limpo antes de começar:
   ```bash
   nft flush ruleset; ip neigh
   ```
4. No **Atacante** (VNC), abrir já o **Wireshark** em `eth0` com o filtro `mysql` e um terminal pronto.
5. Na **Vítima** (VNC), abrir um terminal pronto.

---

## Roteiro dos 5 Minutos ao Vivo

### Passo 1 — Tráfego Normal sem Ataque (0:00 – 1:00)
Na **Vítima** (`172.19.0.3`), mostrar a tabela ARP limpa e executar uma consulta SQL sem cifra:
```bash
ip neigh
mariadb --skip-ssl -h 172.19.0.4 -u app -psenha123 loja -e "SELECT * FROM clientes;"
```
> **O que mostrar:** o **Wireshark no Atacante não capta nada** — o tráfego vai diretamente entre a Vítima e o Servidor.

### Passo 2 — Ataque ARP Spoofing + Interceção em Claro (1:00 – 2:30)
No **Atacante** (`172.19.0.2`), iniciar o envenenamento ARP bidirecional:
```bash
sudo -n /usr/bin/ettercap -T -o -i eth0 -M arp:remote /172.19.0.3// /172.19.0.4//
```
Na **Vítima**, repetir a consulta e mostrar a tabela ARP envenenada (`172.19.0.4` agora tem o MAC do atacante!):
```bash
ip neigh
mariadb --skip-ssl -h 172.19.0.4 -u app -psenha123 loja -e "SELECT * FROM clientes;"
```
> **O que mostrar:** no **Wireshark do Atacante**, aparecem os pacotes `MySQL` → botão direito → **Follow → TCP Stream** → vê-se `SELECT * FROM clientes`, `Ana`, `100.00`, `Bruno`, `250.00` em texto claro!

### Passo 3 — Mitigação de Confidencialidade com TLS (2:30 – 3:30)
Com o Ettercap **ainda a correr**, na **Vítima** ligar **com TLS** (sem `--skip-ssl`):
```bash
mariadb --ssl -h 172.19.0.4 -u app -psenha123 loja -e "SELECT * FROM clientes;"
```
> **O que mostrar:** no **Wireshark**, o filtro `mysql` não mostra a query; mudando para `tcp.port == 3306` vê-se tráfego `TLSv1.3` cifrado — o atacante está no meio, mas não consegue ler nada.

### Passo 4 — Deteção e Mitigação Automática com Detetor v2 (3:30 – 5:00)
Parar brevemente o Ettercap (**Ctrl+C**), limpar a cache e mostrar o detetor a reagir em tempo real no **Servidor** (`172.19.0.4`):
```bash
# No Servidor: arrancar o detetor (v1 no /root/detetor_arp.py ou v2 em tests/)
python3 /root/detetor_arp.py
```
*(Ou, se quiseres mostrar o **v2 completo** nos dois hosts, usar o banco `test-server`/`test-victim` já a correr com `python3 /lab/detetor_arp_v2.py --iface eth0 --mode mitigate --ref /lab/resultados/ref_macs.txt`!)*

Voltar a iniciar o Ettercap no Atacante → o detetor alerta instantaneamente (~30 ms), cria as regras `nftables` e repõe a tabela ARP. Confirmar no Servidor:
```bash
nft list ruleset
ip neigh
```
> **Fecho (5:00):** Mostrar que o MAC do atacante ficou bloqueado no `nftables`, a tabela ARP voltou ao MAC legítimo e o Wireshark deixou de receber tráfego SQL.
