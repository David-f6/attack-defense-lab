# Scénario 05 : découverte de contenu web (brute force de répertoires)

| | |
|---|---|
| **Tactique MITRE ATT&CK** | Reconnaissance (TA0043) |
| **Technique** | [T1595.003 - Active Scanning: Wordlist Scanning](https://attack.mitre.org/techniques/T1595/003/) |
| **Attaquant** | `kali` (10.10.10.10) |
| **Cible** | DVWA (10.10.20.10) |
| **Détection** | Suricata (`1050001`, `1050002`) + logs Apache dans Loki |
| **Profil** | `light` |

## Objectif

Trouver les pages et fichiers non liés depuis le site (interface d'admin, sauvegardes, `phpinfo`, `.git`…) en essayant des milliers de chemins issus d'une liste de mots.

## Attaque

```bash
docker exec adlab-kali gobuster dir -q -t 20 \
  -u http://10.10.20.10 -w /usr/share/dirb/wordlists/common.txt
```

Résultat attendu (extrait) : `/config`, `/docs`, `/external`, `/index.php`, `/phpinfo.php`, `/robots.txt`… Plus de 4 600 requêtes envoyées en quelques secondes, dont l'immense majorité répond `404`.

## Ce que la détection doit voir

| Source | Indicateur | Remarque |
|---|---|---|
| Suricata | User-Agent `gobuster/3.x` | 1 seule alerte par minute grâce à `threshold: limit` |
| Suricata | Plus de 30 réponses `404` en 10 s vers un même client | Comportemental : vaut pour dirb, ffuf, feroxbuster… |
| Apache | Rafale de `404` depuis la même IP (routeur, SNAT) | |
| Apache | Accès réussis (`200`) au milieu des 404 : ce que l'attaquant a **trouvé** | À examiner en priorité |

## Règles Suricata

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB DISCOVERY User-Agent gobuster"; flow:established,to_server; http.user_agent; content:"gobuster"; nocase; threshold:type limit, track by_src, count 1, seconds 60; classtype:attempted-recon; sid:1050001; rev:2;)
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"LAB DISCOVERY rafale de reponses 404"; flow:established,to_client; http.stat_code; content:"404"; threshold:type both, track by_dst, count 30, seconds 10; classtype:attempted-recon; sid:1050002; rev:1;)
```

- La règle `1050002` regarde les **réponses** (`$HOME_NET -> $EXTERNAL_NET`, `to_client`) et compte par **destination** (`track by_dst`), c'est-à-dire par client.
- `threshold: type limit` vs `type both` : `limit` alerte sur les N premiers événements puis se tait ; `both` attend d'atteindre le seuil, puis alerte une fois par fenêtre.

## Requêtes LogQL

```logql
# Nombre de 404 par minute côté DVWA
sum by (service) (count_over_time({service="dvwa"} |= "\" 404 " [1m]))

# Ce que l'outil a trouvé : réponses 200 avec son User-Agent
{service="dvwa"} |= "gobuster" |= "\" 200 "
```

## Remédiation

1. **Ne rien laisser traîner** dans la racine web : `phpinfo.php`, sauvegardes, `.git/`, fichiers de configuration, documentation.
2. **Protéger les zones d'administration** (authentification, filtrage IP).
3. **Limiter le débit** par IP (`mod_evasive`, reverse proxy, WAF) et bannir les clients qui accumulent les 404.
4. Ne pas compter sur `robots.txt` pour cacher quoi que ce soit : c'est la première chose qu'un attaquant lit.

## Limites de la détection

- `-a "Mozilla/5.0 ..."` change le User-Agent : la règle `1050001` ne voit plus rien.
- `--delay 1s` ou un faible nombre de threads passe sous le seuil de 30 réponses en 10 s.
- Certains sites renvoient `200` ou `302` pour toute page inconnue (page d'erreur personnalisée, SPA) : la règle sur les 404 devient aveugle. C'est le cas de Juice Shop.
