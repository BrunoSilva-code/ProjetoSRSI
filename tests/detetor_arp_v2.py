#!/usr/bin/env python3
"""Detetor de ARP spoofing v2 -- deteccao + mitigacao com metricas.

Melhorias face ao detetor v1 (ver ../server/detetor_arp.py), respondendo ao
trabalho futuro apontado no relatorio da Parte 1:

  1. TABELA DE REFERENCIA EM FICHEIRO (--ref):
     em vez de confiar cegamente no "primeiro MAC visto" (que falha se o ataque
     ja estiver a decorrer quando o detetor arranca), pode carregar os pares
     IP=MAC legitimos de um ficheiro de confianca. Sem ficheiro, aprende durante
     um periodo inicial (--learn) antes de "armar" a deteccao.

  2. DETECCAO DE MAC DUPLICADO: alem de "IP mudou de MAC", deteta tambem o mesmo
     MAC a responder por varios IP (assinatura classica do MitM, em que o atacante
     se faz passar por cliente E servidor ao mesmo tempo).

  3. REGISTO EM CSV (--log): cada evento fica com timestamp (epoch + ISO) para
     calcular, nos testes, o tempo ate a deteccao e a taxa de falsos positivos.

  4. MITIGACAO EM AMBOS OS HOSTS: o mesmo script corre no servidor E no cliente
     (--mode mitigate), bloqueando o MAC do atacante com nftables e repondo a
     entrada ARP correta localmente em cada host.

Em Docker a interface da rede do lab chama-se 'eth0'.

Exemplos:
    # So deteccao, aprendendo a referencia nos primeiros 5 s, com log:
    python3 detetor_arp_v2.py --iface eth0 --mode detect --learn 5 \
        --log /lab/resultados/detetor.csv --host servidor

    # Deteccao + mitigacao com tabela de confianca:
    python3 detetor_arp_v2.py --iface eth0 --mode mitigate \
        --ref /lab/ref_macs.txt --log /lab/resultados/detetor.csv --host servidor
"""
import argparse
import os
import subprocess
import sys
import time
from datetime import datetime

from scapy.all import ARP, sniff


def now_epoch():
    return time.time()


def iso(ts):
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


class Detetor:
    def __init__(self, args):
        self.iface = args.iface
        self.mode = args.mode
        self.host = args.host
        self.cenario = args.cenario
        self.rep = args.rep
        self.log_path = args.log
        self.learn_until = None          # fim do periodo de aprendizagem (epoch)
        self.ref = {}                    # IP -> MAC de referencia (legitimo)
        self.alerted = set()             # IPs ja tratados
        self.firewall_ready = False
        self.start = now_epoch()

        if args.ref:
            self._load_ref(args.ref)
            print(f"[*] Referencia carregada de {args.ref}: {self.ref}")
        else:
            self.learn_until = self.start + args.learn
            print(f"[*] Sem ficheiro de referencia: a aprender durante {args.learn}s.")

        self._init_log()
        if self.mode == "mitigate":
            self._setup_firewall()

    # ---- referencia e log -------------------------------------------------
    def _load_ref(self, path):
        with open(path) as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                ip, mac = line.split("=", 1)
                self.ref[ip.strip()] = mac.strip().lower()

    def _init_log(self):
        if not self.log_path:
            return
        log_dir = os.path.dirname(os.path.abspath(self.log_path))
        os.makedirs(log_dir, exist_ok=True)
        new = not os.path.exists(self.log_path) or os.path.getsize(self.log_path) == 0
        self.log_fh = open(self.log_path, "a", buffering=1)
        if new:
            self.log_fh.write(
                "epoch,iso,cenario,rep,host,evento,ip,mac_ref,mac_obs,t_desde_inicio_s,detalhe\n"
            )

    def log(self, evento, ip="", mac_ref="", mac_obs="", detalhe=""):
        ts = now_epoch()
        if getattr(self, "log_fh", None):
            self.log_fh.write(
                f"{ts:.3f},{iso(ts)},{self.cenario},{self.rep},{self.host},{evento},{ip},"
                f"{mac_ref},{mac_obs},{ts - self.start:.3f},{detalhe}\n"
            )

    # ---- mitigacao --------------------------------------------------------
    def _run(self, cmd):
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        if r.returncode != 0:
            err = r.stderr.strip().replace(",", ";")[:120]
            print(f"      [!] comando falhou ({r.returncode}): {cmd} -> {err}",
                  file=sys.stderr)
        return r.returncode == 0

    def _setup_firewall(self):
        # Tabela inet bloqueia trafego IPv4/IPv6; tabela arp bloqueia tramas ARP
        # falsificadas na camada 2 para impedir re-envenenamento da cache ARP.
        self._run("nft add table inet filter")
        self._run("nft 'add chain inet filter input "
                  "{ type filter hook input priority 0; policy accept; }'")
        self._run("nft add table arp filter")
        self._run("nft 'add chain arp filter input "
                  "{ type filter hook input priority 0; policy accept; }'")
        self.firewall_ready = True

    def block_attacker(self, mac):
        ok_inet = self._run(f"nft add rule inet filter input ether saddr {mac} drop")
        ok_arp = self._run(f"nft add rule arp filter input ether saddr {mac} drop")
        if ok_inet or ok_arp:
            print(f"      -> MITIGACAO: nftables (inet+arp) a BLOQUEAR o MAC {mac}")
            self.log("mitigacao_block", mac_obs=mac,
                     detalhe=f"nftables drop inet={int(ok_inet)} arp={int(ok_arp)}")

    def restore_arp(self, ip, real_mac):
        ok = self._run(
            f"ip neigh replace {ip} lladdr {real_mac} dev {self.iface} nud permanent"
        )
        if ok:
            print(f"      -> MITIGACAO: ARP de {ip} reposto (permanent) para {real_mac}")
            self.log("mitigacao_arp", ip=ip, mac_ref=real_mac,
                     detalhe="ip neigh replace permanent")

    # ---- processamento de pacotes ----------------------------------------
    def learning(self):
        return self.learn_until is not None and now_epoch() < self.learn_until

    def process(self, pkt):
        if not (pkt.haslayer(ARP) and pkt[ARP].op == 2):   # 2 = resposta ("is-at")
            return
        ip = pkt[ARP].psrc
        mac = pkt[ARP].hwsrc.lower()

        # Fase de aprendizagem (so quando nao ha ficheiro de referencia)
        if self.learning():
            if ip not in self.ref:
                self.ref[ip] = mac
                print(f"[{iso(now_epoch())}] aprendi: {ip} = {mac}")
                self.log("aprendizagem", ip=ip, mac_ref=mac)
            return

        if ip not in self.ref:
            # IP novo depois de armado: regista como referencia tardia, mas
            # continua para verificar se o MAC ja esta associado a outro IP.
            self.ref[ip] = mac
            self.log("ip_novo", ip=ip, mac_ref=mac)

        # (1) IP conhecido passou a responder com outro MAC
        if self.ref[ip] != mac and ip not in self.alerted:
            self.alerted.add(ip)
            real = self.ref[ip]
            print(f"[{iso(now_epoch())}] *** ALERTA: ARP SPOOFING em {ip} ***")
            print(f"      verdadeiro: {real}   atacante: {mac}")
            self.log("alerta_mac_mudou", ip=ip, mac_ref=real, mac_obs=mac)
            if self.mode == "mitigate":
                self.block_attacker(mac)
                self.restore_arp(ip, real)

        # (2) mesmo MAC a responder por varios IP (heuristica de MitM)
        iguais = [i for i, m in self.ref.items() if m == mac and i != ip]
        if iguais and ("dup:" + mac) not in self.alerted:
            self.alerted.add("dup:" + mac)
            print(f"[{iso(now_epoch())}] *** ALERTA: MAC {mac} em varios IP: "
                  f"{[ip] + iguais} ***")
            self.log("alerta_mac_duplicado", mac_obs=mac,
                     detalhe=";".join([ip] + iguais))

    def run(self):
        estado = "ficheiro" if self.learn_until is None else "aprendizagem"
        print(f"[*] detetor v2 a vigiar ARP em {self.iface} "
              f"(modo={self.mode}, referencia={estado}). Ctrl+C para parar.\n")
        self.log("inicio", detalhe=f"modo={self.mode}")
        sniff(iface=self.iface, filter="arp", prn=self.process, store=0)


def parse_args():
    p = argparse.ArgumentParser(description="Detetor de ARP spoofing v2")
    p.add_argument("--iface", default="eth0")
    p.add_argument("--mode", choices=["detect", "mitigate"], default="detect")
    p.add_argument("--ref", help="ficheiro de referencia IP=MAC (opcional)")
    p.add_argument("--learn", type=float, default=5.0,
                   help="segundos de aprendizagem quando nao ha --ref")
    p.add_argument("--log", help="ficheiro CSV para registar eventos")
    p.add_argument("--host", default="host", help="etiqueta do host no log")
    p.add_argument("--cenario", default="", help="etiqueta do cenario no log")
    p.add_argument("--rep", default="", help="numero da repeticao no log")
    return p.parse_args()


if __name__ == "__main__":
    if os.geteuid() != 0:
        print("[!] Corre como root (sniff + nftables).", file=sys.stderr)
    Detetor(parse_args()).run()
