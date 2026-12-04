# Module 1 — Détection hôte avec Falco

Dans le [tuto DVWA](tutorials/dvwa.md), l'injection de commandes a montré une
limite : **l'IDS réseau est aveugle** à l'exécution d'une commande *dans* un
conteneur, car côté réseau ce n'est qu'un POST HTTP ordinaire. Il faut une
sonde qui observe les **appels système** de la cible : c'est **Falco**.

---

## 1. Pourquoi Falco (et pas auditd) ?

- **Falco** se place sur le noyau et voit les `execve`, les ouvertures de
  fichiers, etc., de **tous** les conteneurs à la fois, en les reliant à leur
  nom (`adlab-dvwa`...).
- Il sort du **JSON** que ton pipeline existant (Alloy → Loki → Grafana)
  collecte **sans configuration supplémentaire** : Falco est un conteneur
  `adlab-*`, donc Alloy le ramasse déjà (`job=docker`, `service=falco`).
- Driver **eBPF moderne** (intégré au binaire depuis Falco 0.37) : aucun module
  noyau à compiler, ce qui règle le casse-tête classique sous WSL2.

> **Piège WSL2 :** l'eBPF moderne exige un noyau avec BTF, en pratique
> `uname -r` ≥ 5.8 (les WSL2 récents sont en 5.15/6.x, donc OK). Vérifie avec
> `uname -r`. Si Falco refuse de démarrer, regarde `docker logs adlab-falco` :
> un message `BTF` ou `modern_ebpf` manquant indique un noyau trop ancien — il
> faut alors mettre WSL à jour (`wsl --update` depuis PowerShell).

Le conteneur tourne en `privileged` : l'eBPF a besoin d'un accès noyau. C'est un
compromis assumé **en lab** ; en production on restreint aux capacités
`CAP_BPF`, `CAP_PERFMON`, `CAP_SYS_RESOURCE`.

---

## 2. Les règles du lab

On ne charge **que** `detection/falco/rules/lab_rules.yaml` (pas les règles par
défaut, trop bavardes) — signal propre, centré sur nos scénarios :

| Règle | Déclencheur | Priorité | MITRE |
|---|---|---|---|
| **LAB webshell** | un serveur web (`apache2`, `php`, `node`...) lance un shell | CRITICAL | T1059 |
| **LAB recon** | `id`, `uname`, `cat`... lancés depuis un shell/serveur web | WARNING | T1082, T1083 |
| **LAB privesc** | `sudo`, `su`, `pkexec`, `chmod`... dans une cible | CRITICAL | T1548 |
| **LAB secrets** | lecture de `/etc/shadow`, `id_rsa`, `.kdbx` | CRITICAL | T1552.001 |

Chaque règle est auto-portée (ses macros `lab_spawned_process`, `lab_in_target`
sont définies dans le fichier) : tu peux la lire de haut en bas sans connaître
les règles par défaut de Falco.

---

## 3. Lancer et vérifier

```bash
make up                      # Falco démarre avec le reste
docker logs adlab-falco      # doit afficher "Falco initialized" / "rules loaded"
```

**Rejoue l'injection DVWA** du tuto précédent (le `inject "id"`), puis regarde
les événements hôte :

```bash
# en direct, dans les logs du conteneur
docker logs -f adlab-falco | grep LAB
```

Tu dois voir apparaître, dès le `inject "id"` :

```
LAB webshell: shell lance par le serveur web (parent=apache2 cmd=sh -c ping -c 4 127.0.0.1; id ...)
LAB recon: reconnaissance dans la cible (cmd=id parent=sh ...)
```

**Dans Grafana** (Explore → Loki), la même chose, corrélée au reste :

```logql
{service="falco"} | json | priority=~"Critical|Warning"
  | line_format "{{.priority}}  {{.rule}}  {{.output_fields_proc_cmdline}}"
```

👉 **Le point clé** : l'injection qui ne levait **aucune** alerte réseau lève
maintenant une alerte **hôte**. Réseau et hôte sont complémentaires : l'un voit
le trafic entre machines, l'autre ce qui se passe à l'intérieur.

---

## 4. Aller plus loin : élévation de privilèges

La règle **LAB privesc** attend `sudo`/`su` dans une cible. Pour la déclencher
proprement, il te faut une cible avec une mauvaise config `sudo` (sudoers trop
large) : c'est l'objet d'une cible dédiée qu'on pourra ajouter au profil `full`.
En attendant, tu peux la tester « à la main » depuis une cible :

```bash
docker exec adlab-dvwa sh -c 'su - 2>/dev/null; sudo -n id 2>/dev/null; true'
```

(La commande échoue — `www-data` n'a pas ces droits — mais **la tentative**
est vue par Falco : c'est tout l'intérêt de détecter l'*intention*.)

---

## 5. Remédiation et réglage

- **Côté cible** : image en lecture seule, utilisateur non-root, retrait des
  outils inutiles (`bash`, `nc`) de l'image de production — moins de surface,
  moins de bruit.
- **Côté détection** : chaque règle a une liste (`lab_recon_binaries`...) facile
  à ajuster. Si un binaire légitime fait du bruit, retire-le de la liste plutôt
  que de désactiver la règle.
- **Priorité** : une alerte `CRITICAL` Falco mérite un playbook, comme pour
  Suricata. On pourra brancher une alerte Grafana dessus (module 2 : réponse
  automatisée).

---

**Suite :** module 2 — **réponse automatisée** : une alerte Grafana déclenche un
script qui bloque l'IP de l'attaquant dans le routeur.
