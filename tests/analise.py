#!/usr/bin/env python3
"""Analise dos ensaios -- transforma os CSV de resultados/ em tabelas e graficos.

Le os ficheiros produzidos pelo run_tests.sh e calcula, por cenario:
  - latencia media (+/- desvio-padrao) das consultas e taxa de sucesso (%);
  - consultas SQL legiveis capturadas pelo atacante (confidencialidade);
  - tempo medio (+/- DP) ate a 1.a deteccao (detetor proprio v1/v2 e arpwatch),
    sempre calculado em relacao ao instante t0 de inicio do ataque da mesma
    repeticao e filtrado estritamente por (cenario, rep);
  - validacao do requisito R5 (ataque previo) e do modelo da Seccao VI (lambda).

Gera:
  resultados/resumo.csv            tabela agregada (uma linha por cenario)
  resultados/tabela_comparativa.md tabela em Markdown para o relatorio
  resultados/graficos/*.png        graficos (latencia, sucesso, confidencialidade,
                                   deteccao, lambda_modelo)
"""
import csv
import glob
import os
import statistics as st

RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "resultados")
GRAF = os.path.join(RES, "graficos")

CENARIOS = [
    ("S0_baseline",     "Sem ataque (referencia)"),
    ("S1_sem_defesa",   "Ataque, sem defesa"),
    ("S2_tls",          "Ataque + TLS"),
    ("S3_arp_estatico", "Ataque + ARP estatico"),
    ("S4_detetor_v1",   "Ataque + detetor v1"),
    ("S5_detetor_v2",   "Ataque + detetor v2"),
    ("S6_arpwatch",     "Ataque + arpwatch (baseline)"),
    ("S7_tudo",         "Ataque + tudo (v2+TLS+estatico)"),
]


def read_csv(path):
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8", errors="replace", newline="") as fh:
        return list(csv.DictReader(fh))


def fnum(x, d=None):
    try:
        return float(x)
    except (ValueError, TypeError):
        return d


def stats(xs):
    xs = [x for x in xs if x is not None]
    if not xs:
        return None, None
    m = st.mean(xs)
    sd = st.stdev(xs) if len(xs) >= 2 else 0.0
    return m, sd


def fmt(v, dec=1):
    if v is None or v == "":
        return "-"
    if isinstance(v, float):
        return f"{v:.{dec}f}"
    return str(v)


def fmt_msd(m, sd, dec=1):
    if m is None:
        return "-"
    if sd is None or sd == 0.0:
        return f"{m:.{dec}f}"
    return f"{m:.{dec}f} +/- {sd:.{dec}f}"


def main():
    cliente = read_csv(os.path.join(RES, "cliente.csv"))
    captura = read_csv(os.path.join(RES, "captura.csv"))
    detetor = read_csv(os.path.join(RES, "detetor.csv"))
    arpw = read_csv(os.path.join(RES, "arpwatch.csv"))
    lam_rows = read_csv(os.path.join(RES, "lambda.csv"))
    r5_rows = read_csv(os.path.join(RES, "r5_previo.csv"))

    def load_t0(cen, rep):
        mk = os.path.join(RES, f"ataque_{cen}_{rep}.txt")
        if not os.path.exists(mk):
            return None
        return fnum(open(mk, encoding="utf-8").read().strip())

    def reps_for(cen):
        out = []
        for f in sorted(glob.glob(os.path.join(RES, f"ataque_{cen}_*.txt"))):
            rep = os.path.basename(f).replace(f"ataque_{cen}_", "").replace(".txt", "")
            out.append(rep)
        return out

    def tempo_detecao_v2(cen):
        tempos = []
        reps = reps_for(cen)
        for rep in reps:
            t0 = load_t0(cen, rep)
            if t0 is None:
                continue
            alertas = [
                fnum(r["epoch"]) for r in detetor
                if r.get("cenario") == cen
                and str(r.get("rep", "")) == str(rep)
                and r.get("evento", "").startswith("alerta")
                and fnum(r["epoch"]) is not None
                and fnum(r["epoch"]) >= t0
            ]
            if alertas:
                tempos.append(min(alertas) - t0)
        m, sd = stats(tempos)
        return m, sd, len(tempos), len(reps)

    def tempo_detecao_v1(cen):
        tempos = []
        reps = reps_for(cen)
        for rep in reps:
            t0 = load_t0(cen, rep)
            logp = os.path.join(RES, f"detetor_v1_{cen}_{rep}.log")
            if t0 is None or not os.path.exists(logp):
                continue
            with open(logp, encoding="utf-8", errors="replace") as fh:
                for linha in fh:
                    if "ALERTA" in linha:
                        ep = fnum(linha.split()[0])
                        if ep is not None and ep >= t0:
                            tempos.append(ep - t0)
                            break
        m, sd = stats(tempos)
        return m, sd, len(tempos), len(reps)

    def tempo_detecao_arpwatch(cen):
        tempos = []
        reps = reps_for(cen)
        for rep in reps:
            t0 = load_t0(cen, rep)
            if t0 is None:
                continue
            alertas = [
                fnum(r["epoch"]) for r in arpw
                if r.get("cenario") == cen
                and str(r.get("rep", "")) == str(rep)
                and r.get("evento") == "deteccao"
                and fnum(r["epoch"]) is not None
                and fnum(r["epoch"]) >= t0
            ]
            if alertas:
                tempos.append(min(alertas) - t0)
        m, sd = stats(tempos)
        return m, sd, len(tempos), len(reps)

    resumo = []
    for cen, desc in CENARIOS:
        c = [r for r in cliente if r.get("cenario") == cen]
        lat_m, lat_sd = stats([fnum(r["latencia_ms"]) for r in c if fnum(r["ok"]) == 1.0])
        ok = [fnum(r["ok"]) for r in c if fnum(r["ok"]) is not None]
        taxa_ok = (100.0 * sum(ok) / len(ok)) if ok else None

        cap = [r for r in captura if r.get("cenario") == cen]
        q_leg_m, q_leg_sd = stats([fnum(r["queries_legiveis"]) for r in cap])
        p3306_m, _ = stats([fnum(r["pacotes_3306"]) for r in cap])
        leg = "SIM" if (q_leg_m or 0) > 0 else "NAO"

        td_m = td_sd = ta_m = ta_sd = None
        det_str = "-"
        if cen == "S4_detetor_v1":
            td_m, td_sd, n_det, n_tot = tempo_detecao_v1(cen)
            det_str = f"{n_det}/{n_tot}" if n_tot else "-"
        elif cen in ("S5_detetor_v2", "S7_tudo"):
            td_m, td_sd, n_det, n_tot = tempo_detecao_v2(cen)
            det_str = f"{n_det}/{n_tot}" if n_tot else "-"
        elif cen == "S6_arpwatch":
            ta_m, ta_sd, n_det, n_tot = tempo_detecao_arpwatch(cen)
            det_str = f"{n_det}/{n_tot}" if n_tot else "-"

        resumo.append({
            "cenario": cen, "descricao": desc,
            "latencia_ms": lat_m, "latencia_sd": lat_sd,
            "sucesso_%": taxa_ok,
            "pacotes_3306_med": p3306_m,
            "sql_legivel": leg,
            "queries_legiveis_med": q_leg_m, "queries_legiveis_sd": q_leg_sd,
            "t_detecao_detetor_s": td_m, "t_detecao_detetor_sd": td_sd,
            "t_detecao_arpwatch_s": ta_m, "t_detecao_arpwatch_sd": ta_sd,
            "detecoes": det_str,
        })

    os.makedirs(GRAF, exist_ok=True)

    # resumo.csv
    cols = [
        "cenario", "descricao", "latencia_ms", "latencia_sd", "sucesso_%",
        "pacotes_3306_med", "sql_legivel", "queries_legiveis_med",
        "t_detecao_detetor_s", "t_detecao_detetor_sd",
        "t_detecao_arpwatch_s", "t_detecao_arpwatch_sd", "detecoes",
    ]
    with open(os.path.join(RES, "resumo.csv"), "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(cols)
        for r in resumo:
            row = []
            for k in cols:
                v = r.get(k)
                if k.startswith("t_detecao"):
                    row.append(fmt(v, 3))
                else:
                    row.append(fmt(v, 1))
            w.writerow(row)

    # tabela_comparativa.md
    with open(os.path.join(RES, "tabela_comparativa.md"), "w", encoding="utf-8") as fh:
        fh.write(
            "| Cenario | SQL legivel? | Queries em claro (med) | "
            "Latencia OK (ms) | Sucesso (%) | Detecao proprio (s) | "
            "Detecao arpwatch (s) | Detecoes |\n"
        )
        fh.write("|---|---|---:|---:|---:|---:|---:|---:|\n")
        for r in resumo:
            fh.write(
                f"| {r['descricao']} | {r['sql_legivel']} | "
                f"{fmt(r['queries_legiveis_med'], 1)} | "
                f"{fmt_msd(r['latencia_ms'], r['latencia_sd'], 1)} | "
                f"{fmt(r['sucesso_%'], 1)} | "
                f"{fmt_msd(r['t_detecao_detetor_s'], r['t_detecao_detetor_sd'], 3)} | "
                f"{fmt_msd(r['t_detecao_arpwatch_s'], r['t_detecao_arpwatch_sd'], 3)} | "
                f"{r['detecoes']} |\n"
            )

    print("[*] resumo.csv e tabela_comparativa.md escritos em", RES)
    _graficos(resumo, lam_rows)
    print("\nTabela comparativa:\n")
    print(open(os.path.join(RES, "tabela_comparativa.md"), encoding="utf-8").read())

    if r5_rows:
        print("Resultado R5 (ataque ja a decorrer antes do detetor):")
        for r in r5_rows:
            print(" ", r)


def _graficos(resumo, lam_rows):
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        import numpy as np
    except ImportError:
        print("[!] matplotlib/numpy nao instalados; saltei os graficos.")
        return

    labels = [r["cenario"].replace("_", "\n", 1) for r in resumo]

    # 1) latencia media (apenas consultas bem sucedidas)
    lat = [r["latencia_ms"] or 0 for r in resumo]
    lat_sd = [r["latencia_sd"] or 0 for r in resumo]
    plt.figure(figsize=(10, 4.6))
    plt.bar(labels, lat, yerr=lat_sd, capsize=4, color="#2E6F9E")
    plt.ylabel("Latencia media (ms)")
    plt.title("Impacto no desempenho das consultas SQL por cenario (media +/- DP)")
    plt.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    plt.savefig(os.path.join(GRAF, "latencia.png"), dpi=150)
    plt.close()

    # 2) taxa de sucesso (disponibilidade)
    ok = [r["sucesso_%"] or 0 for r in resumo]
    cores_ok = ["#2E8B57" if v >= 90 else "#D9534F" for v in ok]
    plt.figure(figsize=(10, 4.6))
    bars = plt.bar(labels, ok, color=cores_ok)
    for b, v in zip(bars, ok):
        plt.text(b.get_x() + b.get_width() / 2, v + 2, f"{v:.0f}%",
                 ha="center", va="bottom", fontsize=9)
    plt.ylabel("Consultas com sucesso (%)")
    plt.ylim(0, 112)
    plt.title("Disponibilidade da ligacao SQL por cenario")
    plt.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    plt.savefig(os.path.join(GRAF, "sucesso.png"), dpi=150)
    plt.close()

    # 3) confidencialidade (queries legiveis capturadas pelo atacante)
    leg = [r["queries_legiveis_med"] or 0 for r in resumo]
    cores = ["#D9534F" if v > 0 else "#7F8C8D" for v in leg]
    plt.figure(figsize=(10, 4.6))
    bars = plt.bar(labels, leg, color=cores)
    for b, v in zip(bars, leg):
        if v > 0:
            plt.text(b.get_x() + b.get_width() / 2, v + 0.3, f"{v:.1f}",
                     ha="center", va="bottom", fontsize=9)
    plt.ylabel("Consultas SQL legiveis (media)")
    plt.title("Exposicao de dados ao atacante (vermelho = fuga de dados em claro)")
    plt.grid(axis="y", linestyle="--", alpha=0.35)
    plt.tight_layout()
    plt.savefig(os.path.join(GRAF, "confidencialidade.png"), dpi=150)
    plt.close()

    # 4) tempo ate detecao (em milissegundos): v1 vs v2 vs arpwatch
    det_items = []
    for r in resumo:
        if r["t_detecao_detetor_s"] is not None:
            det_items.append((r["descricao"].replace("Ataque + ", ""),
                              r["t_detecao_detetor_s"] * 1000.0,
                              (r["t_detecao_detetor_sd"] or 0) * 1000.0, "#2E6F9E"))
        if r["t_detecao_arpwatch_s"] is not None:
            det_items.append(("arpwatch (baseline)",
                              r["t_detecao_arpwatch_s"] * 1000.0,
                              (r["t_detecao_arpwatch_sd"] or 0) * 1000.0, "#E67E22"))
    if det_items:
        dlabs = [x[0] for x in det_items]
        dvals = [x[1] for x in det_items]
        dsds = [x[2] for x in det_items]
        dcols = [x[3] for x in det_items]
        plt.figure(figsize=(9, 4.6))
        bars = plt.bar(dlabs, dvals, yerr=dsds, capsize=4, color=dcols)
        for b, v in zip(bars, dvals):
            plt.text(b.get_x() + b.get_width() / 2, v + max(dvals) * 0.03,
                     f"{v:.0f} ms", ha="center", va="bottom", fontsize=9)
        plt.ylabel("Tempo ate 1.a deteccao (ms)")
        plt.title("Tempo ate a deteccao: detetor proprio (v1/v2) vs arpwatch (lambda=4 pkt/s)")
        plt.grid(axis="y", linestyle="--", alpha=0.35)
        plt.tight_layout()
        plt.savefig(os.path.join(GRAF, "deteccao.png"), dpi=150)
        plt.close()

    # 5) validacao do modelo Seccao VI (lambda vs T_det)
    if lam_rows:
        by_lam = {}
        for r in lam_rows:
            l = fnum(r.get("lambda"))
            t = fnum(r.get("t_detecao_s"))
            if l is not None and t is not None:
                by_lam.setdefault(l, []).append(t)
        if by_lam:
            ls = sorted(by_lam.keys())
            ms = [st.mean(by_lam[l]) for l in ls]
            sds = [st.stdev(by_lam[l]) if len(by_lam[l]) >= 2 else 0.0 for l in ls]
            teor_bound = [1.0 / l for l in ls]
            plt.figure(figsize=(8.5, 4.5))
            plt.errorbar(ls, ms, yerr=sds, fmt="o-", capsize=4,
                         color="#2E6F9E", label="Experimental (detetor v2)")
            plt.plot(ls, teor_bound, "--s", color="#E67E22",
                     label="Limite teorico E[T_det] = 1/lambda")
            plt.xlabel("Taxa de envio de pacotes ARP falsificados, lambda (pkt/s)")
            plt.ylabel("Tempo ate a deteccao (s)")
            plt.title("Validacao do modelo da Seccao VI: T_det vs taxa lambda")
            plt.legend()
            plt.grid(True, linestyle="--", alpha=0.35)
            plt.tight_layout()
            plt.savefig(os.path.join(GRAF, "lambda_modelo.png"), dpi=150)
            plt.close()

    print("[*] Graficos escritos em", GRAF)


if __name__ == "__main__":
    main()
