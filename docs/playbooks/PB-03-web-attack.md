# PB-03 : Attaque web détectée par Suricata

| | |
|---|---|
| **Alerte** | Attaque web détectée par Suricata (`adlab-web-attack`) : catégorie `Web Application Attack`, par attaquant |
| **Sévérité** | critical |
| **MITRE ATT&CK** | [T1190 Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/), [T1059.007 JavaScript](https://attack.mitre.org/techniques/T1059/007/) |
| **Détections liées** | Suricata `1030001-2` (SQLi), `1040001-2` (XSS), `1060001` (octet nul) ; Sigma `web_*` |
| **Scénarios** | [03](../../scenarios/03-sql-injection/README.md), [04](../../scenarios/04-xss/README.md), [06](../../scenarios/06-sensitive-files/README.md) |

## 1. Triage : quel type d'attaque, sur quelle application ?

- [ ] Signatures déclenchées et cibles :
  ```logql
  {job="suricata", event_type="alert"} | json | alert_category="Web Application Attack"
    | line_format "{{.alert_signature}}  ->  {{.dest_ip}}:{{.dest_port}}"
  ```
- [ ] Requêtes exactes côté application (Sigma) :
  ```logql
  {service=~"dvwa|juice-shop"} |~ "(?i)union|%3c|javascript|%2500"
  ```

## 2. Investigation : l'attaque a-t-elle réussi ?

Une alerte IDS dit qu'une attaque a été **tentée**. Le code de réponse dit si elle a **abouti** :

| Code HTTP | Lecture |
|---|---|
| `200` avec une réponse volumineuse | données probablement exfiltrées (SQLi réussie) |
| `500` | la requête a cassé la base : injection confirmée, exploitation en cours |
| `401` / `403` / `400` | bloquée par l'application |

- [ ] Codes et tailles de réponse des requêtes suspectes (champs `status` et taille dans la ligne de log).
- [ ] Pour une SQLi sur le login (`1030001`) : un `200` sur `/rest/user/login` = **authentification contournée**.
- [ ] Pour un octet nul (`1060001`) : un `200` = fichier interdit téléchargé.

## 3. Confinement

- [ ] Bloquer la source sur le routeur ([boîte à outils](README.md#boîte-à-outils-commune)).
- [ ] En production : règle WAF virtuelle sur le paramètre vulnérable en attendant le correctif.

## 4. Éradication et rétablissement

- [ ] Corriger la cause : requêtes préparées (SQLi), encodage de sortie + CSP (XSS), liste blanche de fichiers (octet nul).
- [ ] Si des données ont fui : rotation des secrets et des mots de passe concernés.

## 5. Clôture

- [ ] Rapport : vecteur, paramètre vulnérable, réussite oui/non, données exposées, correctif.
