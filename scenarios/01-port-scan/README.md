# Scénario 01 : scan de ports et découverte de services

| | |
|---|---|
| **Tactique MITRE ATT&CK** | Discovery (TA0007) |
| **Technique** | [T1046 - Network Service Discovery](https://attack.mitre.org/techniques/T1046/) |
| **Attaquant** | `kali` (10.10.10.10) |
| **Cibles** | DVWA (10.10.20.10), Juice Shop (10.10.20.11), ssh-weak (10.10.20.12) |
| **Détection** | Suricata (règles `1010001` à `1010003`) + logs applicatifs dans Loki |
| **Profil** | `light` |

## Objectif

Cartographier le réseau cible : quels hôtes répondent, quels ports sont ouverts, quels services et versions tournent derrière. C'est la première étape de presque toute intrusion. La détecter tôt permet de réagir **avant** l'exploitation.

## Attaque

```bash
# 1. Scan SYN (« half-open ») des 1000 premiers ports
docker exec adlab-kali nmap -sS -p 1-1000 10.10.20.10-12

# 2. Détection des versions + scripts NSE par défaut sur les ports connus
docker exec adlab-kali nmap -sV -sC -p 22,80,3000 10.10.20.10-12
```

Résultat attendu :

| Hôte | Port | Service identifié |
|---|---|---|
| 10.10.20.10 | 80/tcp | Apache httpd 2.4 (Debian), cookie `PHPSESSID` sans `HttpOnly` |
| 10.10.20.11 | 3000/tcp | Juice Shop (Node.js) : en-têtes `X-Recruiting`, CORS `*` |
| 10.10.20.12 | 22/tcp | OpenSSH 9.2p1 Debian |

> Le scan `1-1000` ne voit **pas** Juice Shop : il écoute sur le port 3000. Un scan partiel donne une image partielle. Un vrai attaquant enchaîne avec `-p-` (65 535 ports).

## Ce que la détection doit voir

| Source | Indicateur | Pourquoi c'est fiable |
|---|---|---|
| Suricata (réseau) | Rafale de SYN depuis une même IP | Comportemental : indépendant de l'outil |
| Suricata (HTTP) | User-Agent `Nmap Scripting Engine` | Signature par défaut des scripts NSE |
| Suricata (HTTP) | URI `/nmaplowercheck…` | Sonde propre à nmap pour tester les 404 |
| Logs Apache / Juice Shop | Mêmes UA et URI, rafale de 404 | Confirme côté cible (IP = routeur, cf. SNAT) |
| Logs sshd | `Connection from` sans tentative d'authentification | Lecture de bannière |

Côté Suricata, l'IP source est la **vraie** IP de l'attaquant (10.10.10.10). Côté cibles, on voit 10.10.20.254 à cause du SNAT : la corrélation se fait par horodatage.

## Règles Suricata

Dans [`detection/suricata/rules/local.rules`](../../detection/suricata/rules/local.rules) :

```
alert tcp $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB SCAN rafale de SYN (scan de ports probable)"; flags:S,12; threshold:type both, track by_src, count 20, seconds 10; classtype:attempted-recon; sid:1010001; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB SCAN User-Agent Nmap Scripting Engine"; flow:established,to_server; http.user_agent; content:"Nmap Scripting Engine"; nocase; threshold:type limit, track by_src, count 1, seconds 60; classtype:attempted-recon; sid:1010002; rev:2;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB SCAN sonde nmaplowercheck"; flow:established,to_server; http.uri; content:"/nmaplowercheck"; startswith; classtype:attempted-recon; sid:1010003; rev:1;)
```

- `threshold: type both` : une alerte au maximum par fenêtre de 10 s et par source, au lieu d'une par paquet (évite l'*alert fatigue*).
- `threshold: type limit` (règle `1010002`) : on alerte sur la **première** requête NSE, puis on se tait 60 s. Sans ça, chaque requête de nmap produirait une alerte.
- `http.user_agent` / `http.uri` : *sticky buffers*, la recherche porte uniquement sur ce champ HTTP.
- Protocole `http` : la règle s'applique quel que soit le port (80 et 3000).

Vérification :

```bash
docker exec adlab-suricata grep -E "10100(01|02|03)" /var/log/suricata/fast.log | tail
```

## Requêtes LogQL (Grafana → Explore)

```logql
# Alertes du scénario
{job="suricata", event_type="alert"} | json | alert_signature=~"LAB SCAN.*"

# Requêtes nmap vues par les applications web, par service
sum by (job, service) (count_over_time({job=~"docker|juice-shop"} |= "Nmap Scripting Engine" [5m]))

# Lectures de bannière SSH
{service="ssh-weak"} |= "Connection from"
```

## Remédiation

1. **Segmentation et filtrage par défaut** : seul le trafic nécessaire doit atteindre les cibles. C'est le rôle du routeur (`FORWARD DROP` + autorisations explicites).
2. **Réduire la surface** : fermer les services inutiles, n'exposer que les ports métier.
3. **Masquer les versions** : `ServerTokens Prod` et `ServerSignature Off` (Apache), `DebianBanner no` (OpenSSH), retirer les en-têtes trop bavards (`X-Powered-By`, `X-Recruiting`).
4. **Passer de la détection à la prévention** : Suricata en mode IPS (`drop` au lieu de `alert`), ou limitation de débit / blocage temporaire de l'IP source.
5. **Corriger les défauts trouvés** : cookie de session sans `HttpOnly`, CORS `*`.

## Limites de la détection

- Le User-Agent se change trivialement : `--script-args http.useragent="Mozilla/5.0"`. Les règles `1010002/3` ne voient alors plus rien. La règle `1010001` (comportementale) reste efficace.
- Un scan lent (`-T1`, `--scan-delay 5s`) passe sous le seuil de 20 SYN en 10 s. Abaisser le seuil augmente les faux positifs : c'est un compromis à régler selon l'environnement.
- Un scan depuis plusieurs IP (distribué) contourne le `track by_src`.
