# PB-04 : Reconnaissance détectée par Suricata

| | |
|---|---|
| **Alerte** | Reconnaissance détectée par Suricata (`adlab-recon`) : catégorie `Attempted Information Leak`, par attaquant |
| **Sévérité** | warning |
| **MITRE ATT&CK** | [T1046 Network Service Discovery](https://attack.mitre.org/techniques/T1046/), [T1595 Active Scanning](https://attack.mitre.org/techniques/T1595/) |
| **Détections liées** | Suricata `1010001-3`, `1050001-2`, `1060002` ; Sigma `web_scanner_user_agent` |
| **Scénarios** | [01](../../scenarios/01-port-scan/README.md), [05](../../scenarios/05-web-discovery/README.md) |

La reconnaissance n'est pas une compromission, mais c'est souvent **la première étape** d'une attaque. L'objectif est de comprendre ce que l'attaquant a appris.

## 1. Triage : scan de ports, scan web, ou les deux ?

- [ ] Signatures et cibles :
  ```logql
  {job="suricata", event_type="alert"} | json | alert_category="Attempted Information Leak"
    | line_format "{{.alert_signature}}  ->  {{.dest_ip}}"
  ```
- [ ] Outil identifiable ? (User-Agent `Nmap Scripting Engine`, `gobuster`...)
  ```logql
  {service=~"dvwa|juice-shop"} |~ "(?i)nmap|gobuster|nikto|sqlmap"
  ```

## 2. Investigation : qu'est-ce qui a été découvert ?

- [ ] Ports scannés et **ouverts** : flux Suricata vers la cible avec réponse.
  ```logql
  {job="suricata", event_type="flow"} | json | src_ip="10.10.10.10" | flow_state="established"
  ```
- [ ] Pages trouvées par le scan web : réponses **200** au milieu des 404.
  ```logql
  {service="dvwa"} |= "gobuster" !~ "\" 404 "
  ```
- [ ] La même source déclenche-t-elle déjà d'autres alertes (PB-01, PB-03) ? Si oui, l'attaque est passée à la phase suivante : prioriser ce playbook-là.

## 3. Confinement

- [ ] Optionnel pour une reconnaissance isolée : bloquer la source ([boîte à outils](README.md#boîte-à-outils-commune)).
- [ ] Surveiller la source : toute alerte suivante passe en priorité haute.

## 4. Éradication et rétablissement

- [ ] Réduire la surface : fermer les ports inutiles, retirer les fichiers et pages trouvés par le scan.

## 5. Clôture

- [ ] Rapport : outil, périmètre scanné, découvertes, actions de réduction de surface.
