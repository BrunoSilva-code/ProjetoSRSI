#!/usr/bin/env bash
# Limpa processos de teste, regras nftables e entradas ARP (incluindo PERMANENT)
# dentro de um contentor do banco de ensaios.
set +e

# Matar processos de teste por padrao regex [x] para nunca matar este script
pkill -f '[d]etetor_arp'   >/dev/null 2>&1
pkill -f '[a]taque.py'     >/dev/null 2>&1
pkill -f '[a]rpwatch'      >/dev/null 2>&1
pkill -f '[c]aptura.py'    >/dev/null 2>&1
pkill -x tshark            >/dev/null 2>&1

# Limpar firewall nftables (todas as familias: inet, arp, etc.)
nft flush ruleset          >/dev/null 2>&1

# Remover entradas ARP estaticas (PERMANENT) e dinamicas
for ip in 172.23.0.2 172.23.0.3 172.23.0.4; do
  ip neigh del "$ip" dev eth0 >/dev/null 2>&1
done
ip neigh flush all         >/dev/null 2>&1

# Limpar temporarios
rm -f /tmp/arpwatch.dat /tmp/captura_*.pcap >/dev/null 2>&1
exit 0
