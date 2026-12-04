# PB-05 : Tempête d'alertes IDS

| | |
|---|---|
| **Alerte** | Tempête d'alertes IDS (`adlab-alert-storm`) : plus de 50 alertes Suricata en 5 min depuis une même source |
| **Sévérité** | critical |
| **MITRE ATT&CK** | selon les signatures (souvent T1595, T1190) |
| **Détections liées** | toutes les règles Suricata |

Une tempête signifie soit une **attaque automatisée** (scanner de vulnérabilités, outil d'exploitation), soit une **règle trop bruyante**. Le triage tranche entre les deux.

## 1. Triage : attaque ou règle bruyante ?

- [ ] Répartition par signature :
  ```logql
  sum by (alert_signature) (count_over_time({job="suricata", event_type="alert"} | json [5m]))
  ```
- [ ] **Une seule signature** qui domine, sur un trafic légitime → règle bruyante : aller en clôture et ajuster la règle (`threshold`).
- [ ] **Plusieurs signatures** de catégories différentes → attaque automatisée : continuer.

## 2. Investigation

- [ ] Quelles phases sont couvertes ? Recon ([PB-04](PB-04-recon.md)), exploitation web ([PB-03](PB-03-web-attack.md)), brute force ([PB-01](PB-01-ssh-bruteforce.md)).
- [ ] Ouvrir les playbooks correspondants, en commençant par le plus avancé dans la kill chain.

## 3. Confinement

- [ ] Bloquer la source sans attendre : à ce volume, l'automatisation va plus vite que l'analyste ([boîte à outils](README.md#boîte-à-outils-commune)).

## 4. Éradication et rétablissement

- [ ] Selon les playbooks spécifiques ouverts à l'étape 2.

## 5. Clôture

- [ ] Rapport global de l'incident, avec renvoi vers chaque playbook déroulé.
- [ ] Si règle bruyante : ajuster son seuil, rejouer `make test` pour vérifier que la détection fonctionne toujours.
