#!/usr/bin/env python3
"""Cliente de carga -- simula o utilizador legitimo a consultar a BD.

Executa N consultas SQL a base de dados do servidor, medindo a latencia de cada
uma e registando se teve sucesso. Permite escolher entre ligacao SEM cifra
(--ssl disable, cenario vulneravel) e COM cifra (--ssl require, mitigacao TLS).

O CSV resultante (--log) alimenta as metricas de:
  - latencia da consulta (impacto do MitM / reencaminhamento no desempenho);
  - perda de ligacao (consultas falhadas = negacao de servico provocada pela
    mitigacao que bloqueia o MAC que reencaminha o trafego).

Usa o cliente 'mariadb' por subprocess para nao exigir bibliotecas extra.

Exemplo:
    python3 cliente.py --host 172.20.0.4 --user app --password senha123 \
        --db loja --n 20 --interval 0.5 --ssl disable \
        --log /lab/resultados/cliente.csv --cenario S1
"""
import argparse
import os
import subprocess
import time
from datetime import datetime


def iso(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def main():
    p = argparse.ArgumentParser(description="Cliente de carga SQL")
    p.add_argument("--host", required=True)
    p.add_argument("--user", default="app")
    p.add_argument("--password", default="senha123")
    p.add_argument("--db", default="loja")
    p.add_argument("--n", type=int, default=20, help="numero de consultas")
    p.add_argument("--interval", type=float, default=0.5, help="segundos entre consultas")
    p.add_argument("--ssl", choices=["disable", "require"], default="disable")
    p.add_argument("--query", default="SELECT * FROM clientes;")
    p.add_argument("--log", help="ficheiro CSV de saida")
    p.add_argument("--cenario", default="", help="etiqueta do cenario no log")
    p.add_argument("--timeout", type=float, default=10.0)
    args = p.parse_args()

    ssl_flag = "--skip-ssl" if args.ssl == "disable" else "--ssl"
    base = ["mariadb", ssl_flag, "-h", args.host, "-u", args.user,
            f"-p{args.password}", "--connect-timeout", str(int(args.timeout)),
            args.db, "-e", args.query]

    log_fh = None
    if args.log:
        os.makedirs(os.path.dirname(args.log), exist_ok=True)
        new = not os.path.exists(args.log)
        log_fh = open(args.log, "a", buffering=1)
        if new:
            log_fh.write("epoch,iso,cenario,tentativa,ssl,latencia_ms,ok,detalhe\n")

    ok_total = 0
    for i in range(1, args.n + 1):
        t0 = time.time()
        try:
            r = subprocess.run(base, capture_output=True, text=True,
                               timeout=args.timeout + 2)
            ok = (r.returncode == 0)
            detalhe = "" if ok else r.stderr.strip().replace(",", ";")[:120]
        except subprocess.TimeoutExpired:
            ok = False
            detalhe = "timeout"
        lat_ms = (time.time() - t0) * 1000.0
        ok_total += int(ok)
        marca = "OK" if ok else "FALHOU"
        print(f"[{iso(t0)}] consulta {i}/{args.n}: {marca}  {lat_ms:.1f} ms"
              f"{'  ' + detalhe if detalhe else ''}")
        if log_fh:
            log_fh.write(f"{t0:.3f},{iso(t0)},{args.cenario},{i},{args.ssl},"
                         f"{lat_ms:.1f},{int(ok)},{detalhe}\n")
        time.sleep(args.interval)

    print(f"[*] Terminado: {ok_total}/{args.n} consultas com sucesso "
          f"({100.0 * ok_total / args.n:.0f}%).")


if __name__ == "__main__":
    main()
