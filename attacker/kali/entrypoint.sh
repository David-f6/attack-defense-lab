#!/bin/sh
# Kali : ajoute la route vers les cibles via le routeur-IDS, puis lance la commande.
set -eu
TARGETS_NET="${TARGETS_NET:-10.10.20.0/24}"
ROUTER_IP="${ROUTER_IP:-10.10.10.254}"

ip route replace "$TARGETS_NET" via "$ROUTER_IP"
echo "[kali] route $TARGETS_NET via $ROUTER_IP"
exec "$@"
