#!/bin/sh
# Routeur du lab : relie net_attack et net_targets.
# Seul sens autorisé : attaque -> cibles, avec SNAT.
set -eu

ATTACK_IP="${ATTACK_IP:-10.10.10.254}"
TARGETS_IP="${TARGETS_IP:-10.10.20.254}"

# Docker ne garantit pas l'ordre eth0/eth1 : on retrouve chaque interface par son IP.
iface_of() { ip -o -4 addr show | awk -v ip="$1" '$4 ~ "^"ip"/" {print $2}'; }
ATTACK_IF="$(iface_of "$ATTACK_IP")"
TARGETS_IF="$(iface_of "$TARGETS_IP")"
if [ -z "$ATTACK_IF" ] || [ -z "$TARGETS_IF" ]; then
  echo "[router] ERREUR : interfaces introuvables" >&2; ip -o -4 addr >&2; exit 1
fi
echo "[router] attaque=$ATTACK_IF ($ATTACK_IP)  cibles=$TARGETS_IF ($TARGETS_IP)"

# 1. Le forwarding doit être activé (sysctl dans le compose)
[ "$(cat /proc/sys/net/ipv4/ip_forward)" = "1" ] || { echo "[router] ip_forward=0" >&2; exit 1; }

# 2. Filtrage : tout est interdit par défaut, puis on ouvre un seul sens
iptables -P FORWARD DROP
iptables -F FORWARD
iptables -A FORWARD -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A FORWARD -i "$ATTACK_IF" -o "$TARGETS_IF" -j ACCEPT

# 3. SNAT : les cibles voient le routeur comme source (elles n'ont pas de route retour)
iptables -t nat -F POSTROUTING
iptables -t nat -A POSTROUTING -o "$TARGETS_IF" -j MASQUERADE

echo "[router] prêt"
exec "$@"
