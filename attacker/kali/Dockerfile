FROM kalilinux/kali-rolling

# Outils de base du lab (Metasploit vit dans son propre conteneur, profil full)
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      nmap sqlmap hydra nikto gobuster dirb wordlists \
      curl wget netcat-traditional iproute2 iputils-ping dnsutils \
      openssh-client ftp smbclient python3 python3-requests jq ca-certificates \
 && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
WORKDIR /root
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
CMD ["sleep", "infinity"]
