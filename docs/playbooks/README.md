# Playbooks de réponse à incident

Un playbook par alerte Grafana. Chaque alerte pointe vers le sien via `runbook_url` : depuis **Alerting → Alert rules**, un clic mène à la procédure.

Ils suivent les phases du NIST SP 800-61 : **détection → triage → investigation → confinement → éradication et rétablissement → clôture**.

| Alerte Grafana | Sévérité | Playbook | MITRE ATT&CK |
|---|---|---|---|
| Brute force SSH | critical | [PB-01](PB-01-ssh-bruteforce.md) | T1110.001 |
| Connexion SSH réussie | warning | [PB-02](PB-02-ssh-success.md) | T1078 |
| Attaque web détectée par Suricata | critical | [PB-03](PB-03-web-attack.md) | T1190, T1059.007 |
| Reconnaissance détectée par Suricata | warning | [PB-04](PB-04-recon.md) | T1046, T1595 |
| Tempête d'alertes IDS | critical | [PB-05](PB-05-alert-storm.md) | — |

## Boîte à outils commune

```logql
# Toutes les alertes Suricata d'un attaquant, lisibles
{job="suricata", event_type="alert"} | json | flow_src_ip="10.10.10.10"
  | line_format "{{.alert_signature_id}} {{.alert_signature}}  {{.dest_ip}}:{{.dest_port}}"

# Chronologie : tout ce que la cible a vu sur la même période
{service=~"ssh-weak|dvwa|juice-shop"}
```

**Confinement dans le lab** : le routeur est le seul chemin entre l'attaquant et les cibles. Bloquer une IP source :

```bash
docker exec adlab-router iptables -I FORWARD 1 -s 10.10.10.10 -j DROP   # bloquer
docker exec adlab-router iptables -L FORWARD -v -n --line-numbers      # vérifier (compteur de paquets)
docker exec adlab-router iptables -D FORWARD -s 10.10.10.10 -j DROP    # lever le blocage
```

> En production, ce blocage se ferait sur le pare-feu périmétrique ou l'EDR, avec un ticket qui trace qui a bloqué quoi, quand et pourquoi.
