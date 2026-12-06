#!/usr/bin/env bash
# Teste de FALSO POSITIVO (validacao do prototipo - R10).
#
# Demonstra uma limitacao conhecida (apontada no relatorio): uma troca LEGITIMA
# de endereco MAC -- por exemplo, substituir uma placa de rede -- faz o detetor
# (e o arpwatch) gerar um alerta, apesar de nao haver ataque nenhum.
#
# Uso:  ./teste_falso_positivo.sh
set -u
SRV=test-server; VIC=test-victim
IP_SRV=172.23.0.4; IP_VIC=172.23.0.3
RES=resultados
dex() { docker exec "$1" bash -lc "$2"; }

echo "[*] A limpar estado..."
for c in $SRV $VIC; do
  docker exec "$c" bash /lab/reset_node.sh >/dev/null 2>&1 || true
done
sleep 1

echo "[*] A gerar tabela de confianca com a rede limpa..."
m_srv=$(dex "$SRV" "cat /sys/class/net/eth0/address")
m_vic=$(dex "$VIC" "cat /sys/class/net/eth0/address")
dex "$SRV" "mkdir -p /lab/$RES; printf '%s\n%s\n' '$IP_SRV=$m_srv' '$IP_VIC=$m_vic' > /lab/$RES/ref_fp.txt"

echo "[*] A arrancar o detetor (modo deteccao) no servidor..."
dex "$SRV" "rm -f /lab/$RES/falso_positivo.csv"
docker exec -d "$SRV" bash -lc "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode detect \
    --ref /lab/$RES/ref_fp.txt --log /lab/$RES/falso_positivo.csv --host servidor \
    --cenario R10_falso_positivo --rep 1"
sleep 2

echo "[*] Trafego normal (sem ataque)..."
dex "$VIC" "ping -c2 -W1 $IP_SRV >/dev/null 2>&1; true"
sleep 2

echo "[*] TROCA LEGITIMA de MAC na vitima (simula nova placa de rede)..."
novo="02:42:ac:17:00:99"
dex "$VIC" "ip link set eth0 down; ip link set eth0 address $novo; ip link set eth0 up"
# Limpar cache ARP no servidor (simula expiracao normal da entrada) para que o
# servidor peca ARP e a vitima responda com o novo MAC (ARP reply op=2).
dex "$SRV" "ip neigh del $IP_VIC dev eth0 >/dev/null 2>&1 || true"
sleep 1
dex "$SRV" "ping -c2 -W1 $IP_VIC >/dev/null 2>&1; true"
sleep 2

echo
echo "[*] Eventos registados pelo detetor:"
dex "$SRV" "cat /lab/$RES/falso_positivo.csv 2>/dev/null"
echo
echo "[*] Se aparecer um 'alerta_mac_mudou' para $IP_VIC sem haver atacante,"
echo "    isso e um FALSO POSITIVO -- a limitacao esperada e discutida no relatorio."

# repor o MAC original e limpar
dex "$VIC" "ip link set eth0 down; ip link set eth0 address $m_vic; ip link set eth0 up; true"
dex "$SRV" "pkill -f '[d]etetor_arp' >/dev/null 2>&1 || true; ip neigh del $IP_VIC dev eth0 >/dev/null 2>&1 || true"
