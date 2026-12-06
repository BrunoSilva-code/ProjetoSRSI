#!/usr/bin/env bash
# ============================================================================
#  Banco de ensaios da Parte 2 -- ataque / deteccao / mitigacao com metricas.
#
#  Corre uma matriz de cenarios (S0..S7), o teste R5 (ataque iniciado antes
#  do detetor) e a validacao do modelo de taxa lambda (0.5, 1, 2, 4 pkt/s).
#
#  Pre-requisito:  docker compose -f compose.test.yaml up -d --build
#  Uso:            ./run_tests.sh [N_REPETICOES]
# ============================================================================
set -u

COMPOSE="docker compose -f compose.test.yaml"
SRV=test-server
ATK=test-attacker
VIC=test-victim

IP_SRV=172.23.0.4
IP_ATK=172.23.0.2
IP_VIC=172.23.0.3

REPS="${1:-5}"          # repeticoes por cenario
DUR=24                  # duracao (s) de ataque e captura
NQ=12                   # consultas por ensaio
QINT=0.8                # intervalo entre consultas (s)
QTO=2                   # timeout por consulta (s) para cenarios de bloqueio
RATE=4                  # pacotes ARP falsificados por segundo (lambda)

RES=resultados
REF=/lab/$RES/ref_macs.txt

dex()   { docker exec "$1" bash -lc "$2"; }        # exec em primeiro plano
dexd()  { docker exec -d "$1" bash -lc "$2"; }     # exec em segundo plano

banner() { echo; echo "=================================================="; \
           echo ">>> $*"; echo "=================================================="; }

# --- limpar o estado em todos os nos ---------------------------------------
# NOTA: usar padroes [x] no pkill -f para que o comando NUNCA se mate a si
# proprio (a linha do bash -lc contem '[d]etetor_arp' e nao 'detetor_arp').
reset_all() {
  for c in $SRV $ATK $VIC; do
    docker exec "$c" bash /lab/reset_node.sh >/dev/null 2>&1 || true
  done
  sleep 1
}

# --- aguardar que captura.py termine e grave no CSV ------------------------
wait_captura() {
  local i
  for i in $(seq 1 30); do
    if ! dex "$ATK" "pgrep -f '[c]aptura.py' >/dev/null 2>&1"; then
      return 0
    fi
    sleep 1
  done
}

# --- escrever a tabela de confianca IP=MAC (rede limpa) --------------------
write_ref() {
  local m_srv m_atk m_vic
  m_srv=$(dex "$SRV" "cat /sys/class/net/eth0/address")
  m_atk=$(dex "$ATK" "cat /sys/class/net/eth0/address")
  m_vic=$(dex "$VIC" "cat /sys/class/net/eth0/address")
  dex "$SRV" "mkdir -p /lab/$RES && printf '# tabela de confianca IP=MAC\n%s=%s\n%s=%s\n%s=%s\n' '$IP_SRV' '$m_srv' '$IP_ATK' '$m_atk' '$IP_VIC' '$m_vic' > $REF"
}

# --- aquecimento: trafego legitimo para o detetor/arpwatch aprenderem ------
warmup() {
  dex "$VIC" "ping -c2 -W1 $IP_SRV >/dev/null 2>&1; ping -c2 -W1 $IP_ATK >/dev/null 2>&1; true"
  dex "$SRV" "ping -c2 -W1 $IP_VIC >/dev/null 2>&1; true"
}

# --- aplicar entradas ARP estaticas (cenario de mitigacao preventiva) ------
static_arp() {
  local m_srv m_vic
  m_srv=$(dex "$SRV" "cat /sys/class/net/eth0/address")
  m_vic=$(dex "$VIC" "cat /sys/class/net/eth0/address")
  dex "$VIC" "ip neigh replace $IP_SRV lladdr $m_srv dev eth0 nud permanent"
  dex "$SRV" "ip neigh replace $IP_VIC lladdr $m_vic dev eth0 nud permanent"
}

# --- correr um ataque + cliente, com a defesa indicada ---------------------
#  $1 cenario  $2 defesa  $3 ssl(disable|require)  $4 rep
run_scn() {
  local cen="$1" def="$2" ssl="$3" rep="$4"
  banner "$cen  (defesa=$def, ssl=$ssl)  rep $rep/$REPS"
  reset_all
  write_ref
  [ "$def" = "arp_estatico" ] && static_arp

  # captura sempre a correr no atacante (prova de confidencialidade)
  dexd "$ATK" "python3 -u /lab/captura.py --iface eth0 --duration $DUR \
               --log /lab/$RES/captura.csv --cenario $cen"

  # defesa
  case "$def" in
    detetor_v1)
      # detetor v1 original (first-seen, so servidor)
      dexd "$SRV" "python3 -u /root/detetor_arp.py 2>&1 | \
                   while IFS= read -r l; do echo \"\$(date +%s.%N) \$l\"; done \
                   > /lab/$RES/detetor_v1_${cen}_${rep}.log" ;;
    detetor_v2)
      # detetor v2 (ref file, mitiga nos DOIS hosts)
      dexd "$SRV" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode mitigate \
                   --ref $REF --log /lab/$RES/detetor.csv --host servidor \
                   --cenario $cen --rep $rep"
      sleep 0.3
      dexd "$VIC" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode mitigate \
                   --ref $REF --log /lab/$RES/detetor.csv --host vitima \
                   --cenario $cen --rep $rep" ;;
    arpwatch)
      dexd "$SRV" "python3 -u /lab/arpwatch_baseline.py --iface eth0 \
                   --log /lab/$RES/arpwatch.csv --cenario $cen --rep $rep --duration $DUR" ;;
    tudo)
      static_arp
      dexd "$SRV" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode mitigate \
                   --ref $REF --log /lab/$RES/detetor.csv --host servidor \
                   --cenario $cen --rep $rep"
      sleep 0.3
      dexd "$VIC" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode mitigate \
                   --ref $REF --log /lab/$RES/detetor.csv --host vitima \
                   --cenario $cen --rep $rep" ;;
    nenhuma|*) : ;;
  esac

  sleep 1
  warmup
  sleep 2

  # ataque (exceto cenario base sem ataque)
  if [ "$cen" != "S0_baseline" ]; then
    dexd "$ATK" "python3 -u /lab/ataque.py --iface eth0 --targets $IP_SRV,$IP_VIC \
                 --rate $RATE --duration $DUR --marker /lab/$RES/ataque_${cen}_${rep}.txt"
    sleep 2
  fi

  # carga do cliente (na vitima)
  dex "$VIC" "python3 -u /lab/cliente.py --host $IP_SRV --user app \
              --password senha123 --db loja --n $NQ --interval $QINT \
              --timeout $QTO --ssl $ssl --log /lab/$RES/cliente.csv --cenario $cen"

  # aguardar que a captura termine e grave o CSV antes de limpar
  wait_captura
  reset_all
}

# --- R5: teste com ataque JA A DECORRER antes do detetor arrancar ----------
run_r5_previo() {
  banner "R5: Ataque iniciado ANTES do detetor (v1 vs v2 com --ref)"
  local out="/lab/$RES/r5_previo.csv"
  dex "$SRV" "echo 'detetor,detetou,t_detecao_s' > $out"

  # 1) v1 (first-seen): deve FALHAR (aprende MAC do atacante como referencia)
  reset_all
  dexd "$ATK" "python3 -u /lab/ataque.py --iface eth0 --targets $IP_SRV,$IP_VIC \
               --rate 4 --duration 12 --marker /lab/$RES/ataque_R5_v1.txt"
  sleep 3
  dexd "$SRV" "python3 -u /root/detetor_arp.py 2>&1 | \
               while IFS= read -r l; do echo \"\$(date +%s.%N) \$l\"; done \
               > /lab/$RES/r5_v1.log"
  sleep 6
  if dex "$SRV" "grep -q 'ALERTA' /lab/$RES/r5_v1.log 2>/dev/null"; then
    dex "$SRV" "echo 'detetor_v1,1,0' >> $out"
  else
    dex "$SRV" "echo 'detetor_v1,0,' >> $out"
  fi
  reset_all

  # 2) v2 (com --ref): deve DETETAR mesmo com o ataque ja a decorrer
  write_ref
  dexd "$ATK" "python3 -u /lab/ataque.py --iface eth0 --targets $IP_SRV,$IP_VIC \
               --rate 4 --duration 12 --marker /lab/$RES/ataque_R5_v2.txt"
  sleep 3
  dexd "$SRV" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode detect \
               --ref $REF --log /lab/$RES/detetor.csv --host servidor \
               --cenario R5_ataque_previo --rep 1"
  sleep 5
  local dt
  dt=$(dex "$SRV" "python3 -c \"import csv; rs=[r['t_desde_inicio_s'] for r in csv.DictReader(open('/lab/$RES/detetor.csv')) if r['cenario']=='R5_ataque_previo' and r['evento'].startswith('alerta')]; print(rs[0] if rs else '')\"" 2>/dev/null || true)
  if [ -n "$dt" ]; then
    dex "$SRV" "echo 'detetor_v2,1,$dt' >> $out"
  else
    dex "$SRV" "echo 'detetor_v2,0,' >> $out"
  fi
  reset_all
}

# --- Validacao do modelo da Seccao VI: variacao da taxa lambda -------------
run_lambda_sweep() {
  banner "Validacao do modelo Seccao VI: tempo ate detetar vs taxa lambda"
  local out="/lab/$RES/lambda.csv"
  dex "$SRV" "echo 'lambda,rep,t_detecao_s' > $out"

  for lam in 0.5 1 2 4; do
    for rep in 1 2 3; do
      echo "[*] lambda=$lam pkt/s  rep $rep/3"
      reset_all
      write_ref
      dexd "$SRV" "python3 -u /lab/detetor_arp_v2.py --iface eth0 --mode detect \
                   --ref $REF --log /lab/$RES/detetor_lambda.csv --host servidor \
                   --cenario L_${lam} --rep $rep"
      sleep 1
      local dur_l=8
      [ "$lam" = "0.5" ] && dur_l=10
      dexd "$ATK" "python3 -u /lab/ataque.py --iface eth0 --targets $IP_SRV,$IP_VIC \
                   --rate $lam --duration $dur_l --marker /lab/$RES/ataque_L_${lam}_${rep}.txt"
      sleep $((dur_l - 2))
      dex "$SRV" "python3 -c \"import csv,os; mk='/lab/$RES/ataque_L_${lam}_${rep}.txt'; t0=float(open(mk).read().strip()) if os.path.exists(mk) else None; ts=[float(r['epoch'])-t0 for r in csv.DictReader(open('/lab/$RES/detetor_lambda.csv')) if t0 and r['cenario']=='L_${lam}' and r['rep']=='$rep' and r['evento'].startswith('alerta') and float(r['epoch'])>=t0]; open('$out','a').write(f'${lam},${rep},{min(ts):.4f}\n') if ts else None\""
      reset_all
    done
  done
}

# ---------------------------------------------------------------------------
main() {
  echo "[*] A verificar que os containers estao de pe..."
  if ! docker ps --format '{{.Names}}' | grep -q "$SRV"; then
    echo "[!] Os containers de teste nao estao a correr."
    echo "    Corre primeiro:  $COMPOSE up -d --build"
    exit 1
  fi
  echo "[*] A aguardar que a BD aceite ligacoes..."
  for i in $(seq 1 60); do
    if dex "$SRV" "mysqladmin ping --silent" >/dev/null 2>&1; then break; fi
    sleep 2
  done

  mkdir -p "$RES"
  # limpar resultados anteriores
  rm -f "$RES"/*.csv "$RES"/*.log "$RES"/*.txt 2>/dev/null

  for rep in $(seq 1 "$REPS"); do
    run_scn S0_baseline      nenhuma          disable "$rep"
    run_scn S1_sem_defesa    nenhuma          disable "$rep"
    run_scn S2_tls           nenhuma          require "$rep"
    run_scn S3_arp_estatico  arp_estatico     disable "$rep"
    run_scn S4_detetor_v1    detetor_v1       disable "$rep"
    run_scn S5_detetor_v2    detetor_v2       disable "$rep"
    run_scn S6_arpwatch      arpwatch         disable "$rep"
    run_scn S7_tudo          tudo             require "$rep"
  done

  run_r5_previo
  run_lambda_sweep

  banner "Ensaios terminados. Resultados em tests/$RES/"
  echo "Proximo passo:  python3 analise.py"
}

main "$@"
