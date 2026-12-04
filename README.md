# attack-defense-lab

> Un **lab d'attaque / défense** 100 % local, gratuit et isolé, qui tourne sur un seul PC avec Docker.
> On attaque des cibles vulnérables depuis un conteneur Kali, chaque paquet traverse un point de passage surveillé par un IDS, et on vérifie que chaque attaque lève l'alerte attendue.

![CI](https://github.com/David-f6/attack-defense-lab/actions/workflows/ci.yml/badge.svg)
![status](https://img.shields.io/badge/statut-fonctionnel-brightgreen)
![docker](https://img.shields.io/badge/docker-compose-2496ED?logo=docker&logoColor=white)
![ids](https://img.shields.io/badge/IDS-Suricata%208-EF3B2D)
![logs](https://img.shields.io/badge/logs-Grafana%20%2B%20Loki-F46800?logo=grafana&logoColor=white)
![license](https://img.shields.io/badge/licence-MIT-green)

---

## ⚠️ Avertissement légal

Ce projet contient des **services volontairement vulnérables**. Il est destiné à un **usage strictement local et pédagogique**.

- N'exposez jamais les cibles sur un réseau qui ne vous appartient pas, ni sur Internet.
- N'utilisez les techniques d'attaque documentées ici que contre les conteneurs de ce lab.
- Accéder ou se maintenir frauduleusement dans un système sans autorisation écrite est un délit (articles 323-1 et suivants du Code pénal).

L'auteur décline toute responsabilité en cas d'usage détourné.

---

## Pourquoi ce lab ?

| Domaine | Ce que le lab démontre |
|---|---|
| **Offensif** | Reconnaissance, brute-force, exploitation web (SQLi, XSS, brute force SSH, fichiers exposés) depuis un conteneur Kali |
| **Défensif** | IDS réseau (Suricata) sur un point de passage unique, règles perso, collecte de logs, tableaux de bord d'alertes |
| **DevOps** | Docker Compose, cycle de vie en une commande (`make up/down/reset`), hygiène des secrets, CI (lint, Trivy, gitleaks) |
| **Detection engineering** | Un script Python rejoue chaque scénario et vérifie que l'alerte attendue a bien été levée |

---

## Architecture

```mermaid
flowchart LR
    subgraph ATTACK["net_attack · 10.10.10.0/24 · interne"]
        kali["Kali (attaquant)<br/>10.10.10.10"]
    end

    subgraph GW["Point de passage"]
        router["routeur<br/>attack0 .254 ⇄ targets0 .254<br/>FORWARD deny par défaut + SNAT"]
        suricata["Suricata 8<br/>AF_PACKET sur attack0"]
    end

    subgraph TARGETS["net_targets · 10.10.20.0/24 · interne"]
        dvwa["DVWA<br/>.10"]
        juice["Juice Shop<br/>.11"]
        ssh["ssh-weak<br/>.12"]
    end

    db[("MariaDB<br/>réseau privé")]

    subgraph MONITOR["net_monitor · 10.10.30.0/24"]
        alloy["Grafana Alloy"] --> loki["Loki"] --> grafana["Grafana<br/>127.0.0.1:3000"]
    end

    kali --> router
    router --> dvwa
    router --> juice
    router --> ssh
    dvwa --- db
    suricata -. "eve.json" .-> alloy
    TARGETS -. "logs accès / auth" .-> alloy
```

**Propriétés clés**

- **Segmentation** : l'attaquant et les cibles sont sur deux réseaux internes distincts. Le seul chemin entre eux passe par le conteneur `router`.
- **Point de passage surveillé** : Suricata partage la pile réseau du routeur et écoute l'interface **côté attaque**, *avant* le SNAT. Chaque alerte porte donc la vraie IP de l'attaquant.
- **Filtrage en sortie** : le routeur ne transfère que dans le sens `attaque → cibles`. Une cible compromise ne peut pas ouvrir de connexion vers l'attaquant (pas de reverse shell direct).
- **Architecture 3-tiers** : la base de DVWA est sur un réseau privé, inaccessible depuis l'attaquant.
- **Isolation** : aucune cible ne publie de port sur l'hôte. Seules les interfaces de Grafana et d'Alloy sont exposées, et uniquement sur `127.0.0.1`.

---

## Avancement

| Composant | Statut |
|---|---|
| Squelette du repo, `Makefile`, gestion du `.env` | ✅ fait |
| Réseaux segmentés + routeur (forwarding, deny par défaut, SNAT) | ✅ fait |
| Suricata sur le point de passage + première règle perso | ✅ fait |
| Cibles : SSH faible, DVWA + MariaDB, Juice Shop | ✅ fait |
| Conteneur Kali (route automatique via le routeur) | ✅ fait |
| Loki + Alloy + Grafana (collecte Suricata, sshd, Apache, Juice Shop) | ✅ fait |
| Dashboard Grafana provisionné | ✅ fait |
| 6 scénarios documentés (`/scenarios`) + 14 règles Suricata | ✅ fait |
| Script de detection testing (Python) | ✅ fait |
| Alerting Grafana as code (5 règles LogQL, panneau d'alertes) | ✅ fait |
| CI GitHub Actions (yamllint, ruff, compose, Trivy, gitleaks) | ✅ fait |
| CI de bout en bout : le lab complet + `make test` à chaque push | ✅ fait |
| Règles Sigma (logs) converties en LogQL | ✅ fait |
| Carte MITRE ATT&CK Navigator générée depuis les règles | ✅ fait |
| Playbooks de réponse à incident (5 alertes) | ✅ fait |
| Règles Emerging Threats Open (option `make et`) | ✅ fait |
| Détection hôte (Falco) : webshell, recon, privesc | ✅ fait |

---

## Prérequis

| | Minimum | Testé sur |
|---|---|---|
| OS | Linux, ou Windows 11 + WSL2 | Windows 11 + WSL2 (Ubuntu) |
| Docker | Docker Engine 28+ / Docker Desktop avec Compose v2.36+ | Docker Desktop 4.101, Engine 29, Compose 5.8 |
| RAM pour Docker | 4 Go | 12 Go |
| Disque | ~15 Go | |
| CPU | x86_64 | AMD Ryzen AI 9 340 |
| Outils | `make`, `git`, `openssl`, Python 3 | |

> **Sous WSL2** : clonez le repo **dans** le système de fichiers Linux (`~/…`), pas sous `/mnt/c/…`, et utilisez [`docs/wslconfig.example`](docs/wslconfig.example) pour plafonner la mémoire de la VM.

---

## Démarrage rapide

```bash
git clone git@github.com:David-f6/attack-defense-lab.git
cd attack-defense-lab

make check        # vérifie Docker, Compose, la mémoire et l'emplacement du repo
make up           # crée le .env (mots de passe aléatoires) puis lance le lab
make shell        # ouvre un shell dans Kali
make down         # arrête tout (données conservées)
make reset        # supprime conteneurs, volumes et réseaux, puis relance
```

Grafana : http://127.0.0.1:3000. Identifiants : `grep GRAFANA_ADMIN .env`.

Le dashboard **Lab → Attack-Defense Lab - Vue d'ensemble** est provisionné au démarrage. Après avoir rejoué les scénarios, il ressemble à ceci : chaque règle a levé son alerte, et une seule source d'attaque, Kali (`10.10.10.10`).

![Dashboard Grafana après un make test : compteur d'alertes, chronologie par signature, top signatures et top IP sources](docs/screenshots/dashboard.png)

| Commande | Description |
|---|---|
| `make help` | Liste les commandes |
| `make check` | Vérifie les prérequis |
| `make env` | Crée `.env` depuis `.env.example` avec des secrets aléatoires (idempotent) |
| `make up` | Construit et lance le lab |
| `make down` | Arrête le lab |
| `make reset` | Détruit tout (volumes compris) et repart de zéro |
| `make ps` / `make logs s=<service>` | État des conteneurs / suivi des logs |
| `make shell` | Shell dans le conteneur Kali |
| `make test` | Rejoue les 6 scénarios et vérifie les alertes (detection testing) |
| `make sigma` / `make mitre` | Convertit les règles Sigma en LogQL / régénère la carte MITRE |
| `make et` / `make et-off` | Ajoute ou retire les règles Emerging Threats Open |

---

## Exemples

### 1. Reconnaissance depuis Kali

```bash
make shell
nmap -sV -p 22,80,3000 10.10.20.10-12
```

```text
10.10.20.10  80/tcp   open  http  Apache httpd 2.4.69 ((Debian))
10.10.20.11  3000/tcp open  ppp?  (OWASP Juice Shop)
10.10.20.12  22/tcp   open  ssh   OpenSSH 9.2p1 Debian 2+deb12u10
```

### 2. L'alerte vue par Suricata

```bash
docker exec adlab-suricata tail -n 1 /var/log/suricata/fast.log
```

```text
[**] [1:1000001:1] LAB ICMP echo request vers le reseau cibles [**] [Classification: Misc activity] [Priority: 3] {ICMP} 10.10.10.10:8 -> 10.10.20.12:0
```

La source est la **vraie IP de l'attaquant** (`10.10.10.10`), pas l'adresse SNAT du routeur.

### 3. Les mêmes événements dans Grafana (Explore → Loki)

```logql
# Alertes Suricata, lisibles
{job="suricata", event_type="alert"} | json
  | line_format "{{.src_ip}} -> {{.dest_ip}}  {{.alert_signature}}"

# Logs d'authentification SSH
{service="ssh-weak"}

# Logs d'accès Apache de DVWA, filtrés sur les sondes nmap
{service="dvwa"} |= "Nmap Scripting Engine"
```

Côté Apache, le scan `nmap -sV -sC` de l'exemple 1 est bien visible : User-Agent `Nmap Scripting Engine`, sonde `/nmaplowercheck…` et rafale de 404. La source est `10.10.20.254`, le routeur, à cause du SNAT (voir l'exemple suivant).

![Panneau Accès web : requêtes nmap NSE dans les logs Apache de DVWA](docs/screenshots/web.png)

### 4. Corréler deux sources

À cause du SNAT, sshd voit le routeur comme source. L'horodatage relie l'alerte réseau à l'événement applicatif :

| Heure | Source | Information |
|---|---|---|
| 14:16:01.708 | Suricata | **qui** : `10.10.10.10` → `10.10.20.12` |
| 14:16:02.427 | sshd | **quoi** : connexion sur le port 22, fermée sans authentification |

Les deux panneaux du dashboard montrent ces mêmes événements. Suricata voit la vraie source :

![Flux d'alertes Suricata : 10.10.10.10 vers les trois cibles](docs/screenshots/suricata.png)

sshd, lui, ne voit que le routeur (`10.10.20.254`), une seconde plus tard :

![Panneau SSH : connexions vues depuis 10.10.20.254](docs/screenshots/ssh.png)

### 5. Vérifier le pare-feu du routeur

```bash
docker exec adlab-router iptables -L FORWARD -v -n
```

```text
Chain FORWARD (policy DROP 0 packets, 0 bytes)
 pkts bytes target  prot opt in       out       source     destination
    5   420 ACCEPT  all  --  *        *         0.0.0.0/0  0.0.0.0/0   ctstate RELATED,ESTABLISHED
    1    84 ACCEPT  all  --  attack0  targets0  0.0.0.0/0  0.0.0.0/0
```

Seul le premier paquet d'un flux passe par la règle `attack0 → targets0`. Conntrack gère la suite.

### 6. Écrire sa propre règle

Les règles sont dans [`detection/suricata/rules/local.rules`](detection/suricata/rules/local.rules) (plage de SID `1000000-1999999`, réservée aux règles locales) :

```text
alert icmp $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB ICMP echo request vers le reseau cibles"; itype:8; classtype:misc-activity; sid:1000001; rev:1;)
```

Pour recharger après modification : `docker restart adlab-suricata`.

### 7. Detection testing : tout vérifier en une commande

```bash
make test
```

![Sortie de make test : les 6 scénarios rejoués, 14 détections confirmées](docs/screenshots/test.png)

Le script [`tests/detection_test.py`](tests/detection_test.py) rejoue chaque scénario depuis Kali, lit `eve.json` et échoue si une alerte attendue manque. C'est un **test de non-régression des détections** : après chaque modification de règle, on sait immédiatement si on a cassé quelque chose.

### 8. Alertes Grafana : de la détection à la notification

Les règles d'alerte sont provisionnées comme le reste ([`rules.yml`](detection/grafana/provisioning/alerting/rules.yml)) et évaluées chaque minute par Grafana :

| Alerte | Requête LogQL (résumé) | Seuil | Sévérité |
|---|---|---|---|
| Brute force SSH | `Failed password` sur ssh-weak, 5 min | > 5 | critical |
| Connexion SSH réussie | `Accepted password` sur ssh-weak, 5 min | > 0 | warning |
| Attaque web | alertes Suricata `Web Application Attack`, par IP source | > 0 | critical |
| Reconnaissance | alertes Suricata `Attempted Information Leak`, par IP source | > 0 | warning |
| Tempête d'alertes | toutes les alertes Suricata, par IP source | > 50 | critical |

Chaque règle suit le modèle **A → B → C** : A interroge Loki, B réduit le résultat à un nombre, C le compare au seuil. Le `sum by (attacker)` crée **une alerte par attaquant** (alerting multidimensionnel). Après `make test`, elles passent en *Firing* dans **Alerting → Alert rules** et dans le dernier panneau du dashboard :

![Panneau Alertes Grafana en cours : attaque web, brute force SSH, connexion SSH réussie et reconnaissance en Firing](docs/screenshots/alerting.png)

La *tempête d'alertes* reste normalement au repos : un `make test` complet produit une trentaine d'alertes, sous le seuil de 50.


### 9. Règles Sigma : des détections portables

Suricata surveille le réseau. Les logs applicatifs (sshd, Apache, Juice Shop) ont aussi leurs règles, écrites en [**Sigma**](https://sigmahq.io), le format standard et indépendant du SIEM : une même règle se traduit en LogQL, Splunk SPL, Elastic ou Sentinel KQL.

| Règle | Source | MITRE ATT&CK | Niveau |
|---|---|---|---|
| Échec d'authentification SSH | sshd | T1110.001 | low |
| Brute force SSH (corrélation : > 5 échecs en 5 min) | sshd | T1110.001 | high |
| Connexion SSH réussie | sshd | T1078 | medium |
| User-Agent d'outil de scan | Apache, Juice Shop | T1595.002, T1595.003 | medium |
| Injection SQL UNION SELECT | Apache, Juice Shop | T1190 | high |
| XSS dans l'URL | Apache, Juice Shop | T1059.007 | high |
| Fichier de sauvegarde ou octet nul | Apache, Juice Shop | T1083 | medium |

```bash
pipx install sigma-cli && pipx inject sigma-cli pysigma-backend-loki
make sigma        # affiche la requête LogQL de chaque règle
```

Le *pipeline* [`adlab-loki.yml`](detection/sigma/pipelines/adlab-loki.yml) fait le lien entre la taxonomie générique de Sigma (`cs-uri`, `cs-user-agent`, `linux/sshd`...) et le lab : choix du flux Loki et découpage du format de log *combined* avec le parser `pattern`. La CI convertit toutes les règles à chaque push : une règle invalide casse le build.


### 10. Carte MITRE ATT&CK : la couverture en un coup d'œil

Chaque règle Suricata porte ses identifiants MITRE dans le champ `metadata` (ils apparaissent aussi dans `eve.json`), et chaque règle Sigma dans ses `tags`. Le script [`tools/mitre_layer.py`](tools/mitre_layer.py) les lit et génère un calque [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) : le score d'une technique est le nombre de détections qui la couvrent.

**[➡️ Ouvrir la carte dans ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FDavid-f6%2Fattack-defense-lab%2Fmain%2Fdocs%2Fmitre%2Fattack-layer.json)**

| Technique | Détections |
|---|---|
| T1018 Remote System Discovery | 1 |
| T1046 Network Service Discovery | 3 |
| T1059.007 JavaScript | 3 |
| T1078 Valid Accounts | 1 |
| T1083 File and Directory Discovery | 3 |
| T1110.001 Password Guessing | 4 |
| T1190 Exploit Public-Facing Application | 3 |
| T1595.002 Vulnerability Scanning | 1 |
| T1595.003 Wordlist Scanning | 3 |

```bash
make mitre        # régénère docs/mitre/attack-layer.json
```

La CI vérifie que le calque commité correspond aux règles : ajouter une règle sans régénérer la carte casse le build.


### 11. Playbooks de réponse à incident

Détecter ne suffit pas : chaque alerte Grafana a son **playbook** dans [`docs/playbooks/`](docs/playbooks/README.md), relié par `runbook_url` (un clic depuis l'alerte). Ils suivent les phases du NIST SP 800-61 : triage, investigation, confinement, éradication, clôture, avec les requêtes LogQL et les commandes prêtes à l'emploi.

| Alerte | Playbook |
|---|---|
| Brute force SSH | [PB-01](docs/playbooks/PB-01-ssh-bruteforce.md) |
| Connexion SSH réussie | [PB-02](docs/playbooks/PB-02-ssh-success.md) |
| Attaque web | [PB-03](docs/playbooks/PB-03-web-attack.md) |
| Reconnaissance | [PB-04](docs/playbooks/PB-04-recon.md) |
| Tempête d'alertes | [PB-05](docs/playbooks/PB-05-alert-storm.md) |

Le confinement s'appuie sur l'architecture : le routeur étant le seul chemin, une règle `iptables` bloque l'attaquant pour toutes les cibles à la fois.

### 12. Option : règles Emerging Threats Open

```bash
make et        # télécharge ET Open avec suricata-update et relance Suricata
make et-off    # revient aux 14 règles du lab
```

[ET Open](https://rules.emergingthreats.net/) est le jeu de règles communautaire le plus utilisé avec Suricata : des dizaines de milliers de signatures (scanners, malwares, exploits connus). Il tourne **en plus** des règles du lab grâce au fichier [`docker-compose.et.yml`](docker-compose.et.yml), qui passe Suricata de `-S` (règles du lab uniquement) à `-s` (règles du lab ajoutées à celles de suricata-update).

C'est volontairement une option : un jeu de règles généraliste génère beaucoup plus d'alertes (dont des alertes de type `ET INFO` peu utiles ici) et demande du **tuning** pour rester exploitable. Comparer le dashboard avec et sans ET est un bon exercice de réduction du bruit. La CI vérifie à chaque push que les règles du lab se chargent avec la dernière version d'ET Open.

---

## Scénarios

| # | Scénario | MITRE ATT&CK | Cible |
|---|---|---|---|
| 01 | [Scan de ports et de services](scenarios/01-port-scan/README.md) | T1046 | toutes |
| 02 | [Brute force SSH](scenarios/02-ssh-bruteforce/README.md) | T1110.001 | ssh-weak |
| 03 | [Injection SQL](scenarios/03-sql-injection/README.md) | T1190 | Juice Shop |
| 04 | [Cross-site scripting](scenarios/04-xss/README.md) | T1059.007 | Juice Shop |
| 05 | [Découverte de contenu web](scenarios/05-web-discovery/README.md) | T1595.003 | DVWA |
| 06 | [Fichiers sensibles exposés](scenarios/06-sensitive-files/README.md) | T1083 | Juice Shop |

Chaque fiche détaille les commandes d'attaque, ce que la détection doit voir, les règles Suricata, les requêtes LogQL, la remédiation et les **limites** de chaque détection (comment la contourner).

---

## Arborescence

```text
attack-defense-lab/
├── Makefile                      # cycle de vie en une commande
├── docker-compose.yml            # réseaux, routeur, IDS, cibles, supervision
├── docker-compose.et.yml         # option : règles Emerging Threats Open
├── .env.example                  # variables documentées ; le vrai .env est ignoré par Git
├── attacker/kali/                # image Kali + route automatique
├── network/router/               # routeur : forwarding, deny par défaut, SNAT
├── targets/ssh-weak/             # serveur SSH volontairement faible
├── detection/
│   ├── suricata/rules/           # règles Suricata perso
│   ├── sigma/                    # règles Sigma (logs) + pipeline vers Loki
│   ├── alloy/config.alloy        # collecte des logs vers Loki
│   ├── loki/loki.yml             # stockage des logs
│   └── grafana/provisioning/     # datasource, dashboard et alertes en tant que code
├── docs/                         # playbooks, calque MITRE, captures, config WSL2
├── tools/mitre_layer.py          # génère la carte ATT&CK Navigator
├── scenarios/                    # 6 scénarios documentés (attaque, détection, remédiation)
├── tests/detection_test.py       # detection testing automatisé
└── .github/                     # CI (lint, compose, règles, Trivy, gitleaks) + Dependabot
```

---

## Choix de conception

### Pourquoi Grafana + Loki plutôt que Wazuh ou ELK ?

| Stack | RAM (approx.) | Remarques |
|---|---|---|
| Wazuh | 4–6 Go | Excellent HIDS, mais l'indexeur (OpenSearch) exige de régler `vm.max_map_count` et des agents dans chaque cible |
| ELK | 2–4 Go pour Elasticsearch seul | Même piège `vm.max_map_count` sous WSL2 |
| **Grafana + Loki + Alloy** | **~0,5–1 Go** | Lit nativement l'`eve.json` de Suricata et les logs Docker, LogQL suffit pour les requêtes de détection |

La stack légère laisse le budget RAM aux cibles et à l'attaquant, et évite tout réglage du noyau sous WSL2.

### Pourquoi macvlan plutôt que des réseaux bridge ?

Sur un réseau **bridge** `internal: true`, Docker (v29, backend nftables) installe des règles qui jettent tout paquet dont la destination est hors du sous-réseau du bridge :

```text
iifname "br-2ab638dee410" ip daddr != 10.10.10.0/24 counter drop
```

Un conteneur **ne peut donc pas router** entre deux bridges internes : les paquets sont jetés par l'hôte avant d'atteindre le routeur. Avec **macvlan** (interne, sans interface parente), on obtient des segments L2 purs qui échappent au filtrage de l'hôte, sans aucune sortie. Le routeur reste le seul chemin.

### Pourquoi du SNAT sur le routeur ?

Certaines cibles (Juice Shop) sont livrées sans shell : impossible d'y ajouter une route de retour. Le routeur masque donc le trafic qui sort par `targets0`, et conntrack gère les réponses.
Compromis : les logs côté cibles (accès web, auth SSH) voient l'IP du routeur (`10.10.20.254`). La vraie IP de l'attaquant est conservée dans les alertes Suricata, qui écoutent **avant** le SNAT, et la corrélation se fait par l'horodatage.

### Pourquoi des interfaces nommées (`attack0`, `targets0`) ?

Docker ne garantit pas l'ordre `eth0`/`eth1` d'un redémarrage à l'autre. L'option `interface_name` de Compose fixe des noms stables, pour que Suricata écoute toujours le bon côté. L'entrypoint du routeur détecte en plus les interfaces par leur IP, par sécurité.

### Pourquoi un seul label Loki par source ?

Loki n'indexe que les labels. Mettre l'IP source en label créerait un flux par IP (explosion de **cardinalité**). On garde des labels à faible cardinalité (`job`, `event_type`, `service`) et on filtre le reste à la requête avec `| json`.

---

## Limites connues

- **Socket Docker monté dans Alloy** : `:ro` ne rend **pas** l'API Docker en lecture seule. Quiconque accède au socket peut lancer des conteneurs, donc obtenir root sur l'hôte. Acceptable pour un lab local. En production, il faudrait intercaler un *socket proxy* n'autorisant que `GET /containers`.
- **Images `latest` / rolling** : DVWA ne publie que `latest`, et Kali est une distribution rolling. À terme, ces images seront épinglées par digest.
- **Emerging Threats en option** : `make et` les active, mais le detection testing (`make test`, CI) tourne avec les seules règles du lab pour rester rapide et déterministe.
- **Pas de HTTPS** : les cibles parlent HTTP en clair, ce qui permet à Suricata d'inspecter les requêtes. En production, il faudrait terminer TLS sur un reverse proxy ou s'appuyer sur un WAF.
- **Trivy en CI est informatif** : les cibles sont volontairement vulnérables, le scan de configuration ne bloque donc pas la CI. Seul le scan de secrets est bloquant.

---

## Licence

[MIT](LICENSE). Les applications vulnérables utilisées comme cibles conservent leur propre licence.
