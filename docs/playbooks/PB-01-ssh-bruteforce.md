# PB-01 : Brute force SSH

| | |
|---|---|
| **Alerte** | Brute force SSH (`adlab-ssh-bruteforce`) : plus de 5 `Failed password` en 5 min |
| **Sévérité** | critical |
| **MITRE ATT&CK** | [T1110.001 Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Détections liées** | Suricata `1020001`, `1020002` ; Sigma `ssh_failed_password`, `ssh_bruteforce` |
| **Scénario** | [02 - Brute force SSH](../../scenarios/02-ssh-bruteforce/README.md) |

## 1. Triage (5 min) : vrai positif ?

- [ ] Combien d'échecs, sur quels comptes ?
  ```logql
  {service="ssh-weak"} |= "Failed password" | regexp `for (invalid user )?(?P<user>\S+) from`
  ```
- [ ] Le volume est-il humain (quelques essais) ou automatisé (rafale régulière) ?
- [ ] Suricata confirme-t-il un outil automatisé (`1020002`, bannière `libssh`) ?
  ```logql
  {job="suricata", event_type="alert"} | json | alert_signature_id=~"102000[12]"
  ```

Des dizaines d'échecs en rafale avec un client libssh : **vrai positif**, on continue.

## 2. Investigation : d'où, et est-ce que ça a marché ?

- [ ] **Qui** : sshd voit le routeur (`10.10.20.254`, SNAT). La vraie source est dans Suricata (`flow_src_ip`).
- [ ] **Succès ?** C'est la question critique :
  ```logql
  {service="ssh-weak"} |= "Accepted password"
  ```
  Un `Accepted` **après** les échecs = compte compromis → basculer sur [PB-02](PB-02-ssh-success.md).
- [ ] D'autres cibles visées par la même source ? (boîte à outils, requête par `flow_src_ip`)

## 3. Confinement

- [ ] Bloquer la source sur le routeur (voir [boîte à outils](README.md#boîte-à-outils-commune)).
- [ ] Vérifier que le compteur `DROP` augmente et que les `Failed password` s'arrêtent.

## 4. Éradication et rétablissement

- [ ] Si aucun succès : rien à nettoyer, garder le blocage le temps de l'analyse.
- [ ] Durcir sshd : `PasswordAuthentication no` (clés uniquement), `MaxAuthTries 3`, fail2ban.

## 5. Clôture

- [ ] Rapport : source, comptes visés, nombre d'essais, succès oui/non, actions.
- [ ] Faux positif ? Ajuster le seuil de la règle et le noter.
