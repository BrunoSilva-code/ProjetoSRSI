#!/usr/bin/env python3
"""Baseline de deteccao com arpwatch -- para comparar com o detetor proprio.

O arpwatch e uma ferramenta de referencia que vigia pares IP/MAC e reporta
alteracoes ("changed ethernet address", "flip flop"). Aqui corremo-lo em
primeiro plano e registamos, com timestamp, o instante da PRIMEIRA deteccao,
para o podermos comparar com o detetor proprio (tempo ate detetar).

Limitacao conhecida (entra na discussao do relatorio): o arpwatch so DETETA e
ALERTA (nao mitiga), reporta com resolucao de segundos e nao distingue um
ataque de uma troca legitima de placa de rede.

Exemplo:
    python3 arpwatch_baseline.py --iface eth0 \
        --log /lab/resultados/arpwatch.csv --cenario S6 --duration 20
"""
import argparse
import os
import subprocess
import threading
import time
from datetime import datetime


def iso(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


DET_KEYWORDS = ("changed ethernet address", "flip flop", "ethernet mismatch")


def main():
    p = argparse.ArgumentParser(description="Baseline arpwatch")
    p.add_argument("--iface", default="eth0")
    p.add_argument("--duration", type=float, default=20.0)
    p.add_argument("--log", required=True)
    p.add_argument("--cenario", default="S6")
    p.add_argument("--rep", default="")
    args = p.parse_args()

    log_dir = os.path.dirname(os.path.abspath(args.log))
    os.makedirs(log_dir, exist_ok=True)
    new = not os.path.exists(args.log) or os.path.getsize(args.log) == 0
    log_fh = open(args.log, "a", buffering=1)
    if new:
        log_fh.write("epoch,iso,cenario,rep,evento,t_desde_inicio_s,linha\n")

    datafile = "/tmp/arpwatch.dat"
    # Limpar base de dados do arpwatch entre repeticoes para nao contaminar ensaios
    open(datafile, "w").close()

    start = time.time()
    log_fh.write(f"{start:.3f},{iso(start)},{args.cenario},{args.rep},inicio,0.000,arranque\n")

    # arpwatch -d: primeiro plano, sem fork; -N sem relatorios; -f base de dados
    proc = subprocess.Popen(
        ["arpwatch", "-d", "-N", "-i", args.iface, "-f", datafile],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1)

    detetado = {"ok": False}

    def ler():
        for linha in proc.stdout:
            agora = time.time()
            low = linha.lower()
            if any(k in low for k in DET_KEYWORDS):
                if not detetado["ok"]:
                    detetado["ok"] = True
                    print(f"[{iso(agora)}] arpwatch DETETOU: {linha.strip()}")
                log_fh.write(f"{agora:.3f},{iso(agora)},{args.cenario},{args.rep},"
                             f"deteccao,{agora - start:.3f},"
                             f"{linha.strip().replace(',', ';')}\n")

    t = threading.Thread(target=ler, daemon=True)
    t.start()

    time.sleep(args.duration)
    proc.terminate()
    try:
        proc.wait(timeout=3)
    except subprocess.TimeoutExpired:
        proc.kill()

    if not detetado["ok"]:
        fim = time.time()
        log_fh.write(f"{fim:.3f},{iso(fim)},{args.cenario},{args.rep},"
                     f"sem_deteccao,{fim - start:.3f},nenhuma alteracao reportada\n")
        print("[*] arpwatch nao reportou deteccao na janela observada.")


if __name__ == "__main__":
    main()
