# Scénarios

Chaque scénario suit le même plan : objectif, technique MITRE ATT&CK, commandes d'attaque, ce que la détection doit voir, règles Suricata, requêtes LogQL, remédiation et **limites** de la détection.

| # | Scénario | MITRE | Cible | Règles |
|---|---|---|---|---|
| 01 | [Scan de ports et de services](01-port-scan/README.md) | T1046 | toutes | `1010001`-`1010003` |
| 02 | [Brute force SSH](02-ssh-bruteforce/README.md) | T1110.001 | ssh-weak | `1020001`-`1020002` |
| 03 | [Injection SQL](03-sql-injection/README.md) | T1190 | Juice Shop | `1030001`-`1030002` |
| 04 | [Cross-site scripting](04-xss/README.md) | T1059.007 | Juice Shop | `1040001`-`1040002` |
| 05 | [Découverte de contenu web](05-web-discovery/README.md) | T1595.003 | DVWA | `1050001`-`1050002` |
| 06 | [Fichiers sensibles exposés](06-sensitive-files/README.md) | T1083 | Juice Shop | `1060001`-`1060002` |

## Rejouer et vérifier automatiquement

```bash
make test                                    # tous les scénarios
python3 tests/detection_test.py --only 03 04 # une sélection
python3 tests/detection_test.py --list       # le plan, sans rien lancer
```

Le script lance chaque attaque depuis Kali, lit `eve.json` et vérifie que chaque SID attendu est apparu. Il écrit un rapport JSON dans `reports/` (non versionné) et renvoie un code de sortie non nul si une détection manque.

> Les règles à seuil (`threshold`) n'alertent qu'une fois par fenêtre (10 à 60 s). Attendre une minute entre deux exécutions complètes pour éviter un faux « échec ».

## Convention de SID

`10SSNNN` : `SS` = numéro du scénario, `NNN` = numéro de la règle. `1000001` est le test de fumée ICMP.
