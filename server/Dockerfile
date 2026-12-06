FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive

# tshark/arpwatch nao devem fazer perguntas interativas durante o apt
RUN echo "wireshark-common wireshark-common/install-setuid boolean false" \
        | debconf-set-selections

RUN apt update && apt install -y \
    mariadb-server \
    mariadb-client \
    python3-scapy \
    nftables \
    iproute2 \
    iputils-ping \
    tshark \
    arpwatch \
    procps \
    tcpdump \
    openssl \
    && apt clean

# Aceitar ligacoes de outras maquinas (Cliente) e permitir TLS (mitigacao).
# Os certificados sao gerados no arranque (ver server-start.sh).
RUN mkdir -p /etc/mysql/mariadb.conf.d /etc/mysql/certs \
    && printf '[mysqld]\nbind-address = 0.0.0.0\nssl-cert = /etc/mysql/certs/server-cert.pem\nssl-key = /etc/mysql/certs/server-key.pem\n' \
       > /etc/mysql/mariadb.conf.d/99-lab.cnf

COPY init.sql /root/init.sql
COPY detetor_arp.py /root/detetor_arp.py
COPY server-start.sh /server-start.sh
RUN sed -i 's/\r$//' /server-start.sh && chmod +x /server-start.sh

EXPOSE 3306

CMD ["/server-start.sh"]
