# PB-02 : Connexion SSH réussie

| | |
|---|---|
| **Alerte** | Connexion SSH réussie (`adlab-ssh-success`) : `Accepted password` sur ssh-weak |
| **Sévérité** | warning, **critical** si précédée d'un brute force |
| **MITRE ATT&CK** | [T1078 Valid Accounts](https://attack.mitre.org/techniques/T1078/) |
| **Détections liées** | Sigma `ssh_accepted_password` |
| **Scénario** | [02 - Brute force SSH](../../scenarios/02-ssh-bruteforce/README.md) |

## 1. Triage : connexion légitime ou compte compromis ?

- [ ] Quel compte, à quelle heure ?
  ```logql
  {service="ssh-weak"} |= "Accepted password"
  ```
- [ ] Y a-t-il eu des `Failed password` juste **avant** ? Si oui : **compromission probable**, sévérité critical.
  ```logql
  {service="ssh-weak"} |~ "Failed password|Accepted password"
  ```
- [ ] Une alerte [PB-01](PB-01-ssh-bruteforce.md) est-elle active en même temps ?

## 2. Investigation : qu'a fait l'attaquant ?

- [ ] Sessions ouvertes sur la cible :
  ```bash
  docker exec adlab-ssh-weak who
  docker exec adlab-ssh-weak ps -ef --forest
  ```
- [ ] Historique et fichiers récemment modifiés du compte :
  ```bash
  docker exec adlab-ssh-weak cat /home/admin/.bash_history
  docker exec adlab-ssh-weak find / -xdev -newermt "-1 hour" -type f 2>/dev/null | head -50
  ```
- [ ] Persistance : `authorized_keys`, crontab, nouveaux comptes.
  ```bash
  docker exec adlab-ssh-weak sh -c 'cat /home/*/.ssh/authorized_keys; crontab -l -u admin; tail -5 /etc/passwd'
  ```

## 3. Confinement

- [ ] Bloquer la source sur le routeur ([boîte à outils](README.md#boîte-à-outils-commune)).
- [ ] Couper les sessions actives et verrouiller le compte :
  ```bash
  docker exec adlab-ssh-weak pkill -u admin
  docker exec adlab-ssh-weak passwd -l admin
  ```

## 4. Éradication et rétablissement

- [ ] Changer le mot de passe (`SSH_WEAK_PASSWORD` dans `.env`) ou passer aux clés.
- [ ] Supprimer toute persistance trouvée ; dans le lab, le plus sûr est de **reconstruire** : `docker compose up -d --force-recreate ssh-weak`.

## 5. Clôture

- [ ] Rapport : compte, vecteur (mot de passe deviné), actions de l'attaquant, persistance, remédiation.
- [ ] Leçon : un mot de passe faible exposé finit toujours par tomber.
