#!/bin/sh
# Cible SSH faible : crée l'utilisateur du scénario puis lance sshd au premier plan.
set -eu
: "${SSH_USER:?SSH_USER manquant}"
: "${SSH_PASSWORD:?SSH_PASSWORD manquant}"

id "$SSH_USER" >/dev/null 2>&1 || useradd -m -s /bin/bash "$SSH_USER"
echo "$SSH_USER:$SSH_PASSWORD" | chpasswd

ssh-keygen -A >/dev/null          # clés d'hôte générées au démarrage, jamais dans l'image
exec /usr/sbin/sshd -D -e         # -D : premier plan ; -e : logs sur stderr (docker logs)
