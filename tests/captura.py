#!/usr/bin/env python3
"""Captura e conta trafego SQL legivel -- corre no atacante (no meio).

Usa o tshark para capturar durante --duration segundos o trafego da porta 3306
e conta quantas CONSULTAS SQL ficaram legiveis em claro. E a prova pratica do
impacto do ataque (confidencialidade):

  - cenario vulneravel (sem TLS): as queries aparecem como 'mysql.query' -> N > 0;
  - com TLS: o trafego vai cifrado -> nenhuma query legivel -> N = 0.

Regista no CSV (--log): total de pacotes na porta 3306, numero de queries SQL
legiveis e uma amostra do texto capturado.

Exemplo:
    python3 captura.py --iface eth0 --duration 30 \
        --log /lab/resultados/captura.csv --cenario S1
"""
import argparse
import os
import subprocess
import time
from datetime import datetime


def iso(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def tshark_capture(iface, duration, port, pcap):
    """Captura o trafego da porta para um ficheiro pcap."""
    subprocess.run(
        ["tshark", "-i", iface, "-a", f"duration:{int(duration)}",
         "-w", pcap, "-f", f"tcp port {port}"],
        capture_output=True, text=True)


def tshark_read(pcap, display_filter, fields):
    """Le o pcap aplicando um filtro e devolve as linhas (uma por pacote)."""
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, text=True)
    return [ln for ln in r.stdout.splitlines() if ln.strip()], r.stderr


def main():
    p = argparse.ArgumentParser(description="Captura de SQL legivel (tshark)")
    p.add_argument("--iface", default="eth0")
    p.add_argument("--duration", type=float, default=30.0)
    p.add_argument("--port", type=int, default=3306)
    p.add_argument("--log", help="ficheiro CSV de saida")
    p.add_argument("--cenario", default="")
    args = p.parse_args()

    t0 = time.time()
    print(f"[*] A capturar {args.duration}s em {args.iface} (porta {args.port})...")

    pcap = f"/tmp/captura_{args.cenario or 'x'}.pcap"
    tshark_capture(args.iface, args.duration, args.port, pcap)

    # Total de pacotes na porta da BD capturados
    total, _ = tshark_read(pcap, f"tcp.port=={args.port}", ["frame.number"])
    # Consultas SQL legiveis: so existem se o trafego NAO estiver cifrado.
    # O dissetor mysql so extrai a query quando o conteudo esta em claro.
    queries, err = tshark_read(pcap, "mysql.query", ["mysql.query"])

    n_total = len(total)
    n_queries = len(queries)
    amostra = (queries[0][:80].replace(",", " ") if queries else "")
    legivel = "SIM" if n_queries > 0 else "NAO"

    print(f"[*] Pacotes porta {args.port}: {n_total}")
    print(f"[*] Consultas SQL legiveis: {n_queries}  (dados em claro: {legivel})")
    if amostra:
        print(f"[*] Amostra capturada: {amostra}")
    if err.strip() and n_total == 0 and n_queries == 0:
        print(f"[!] tshark: {err.strip().splitlines()[-1][:120]}")

    if args.log:
        os.makedirs(os.path.dirname(args.log), exist_ok=True)
        new = not os.path.exists(args.log)
        with open(args.log, "a") as fh:
            if new:
                fh.write("epoch,iso,cenario,pacotes_3306,queries_legiveis,"
                         "dados_em_claro,amostra\n")
            fh.write(f"{t0:.3f},{iso(t0)},{args.cenario},{n_total},{n_queries},"
                     f"{legivel},{amostra}\n")


if __name__ == "__main__":
    main()
