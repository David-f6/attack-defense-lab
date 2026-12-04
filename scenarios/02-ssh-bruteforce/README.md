# Scénario 02 : brute force SSH

| | |
|---|---|
| **Tactique MITRE ATT&CK** | Credential Access (TA0006) |
| **Technique** | [T1110.001 - Brute Force: Password Guessing](https://attack.mitre.org/techniques/T1110/001/) |
| **Attaquant** | `kali` (10.10.10.10) |
| **Cible** | ssh-weak (10.10.20.12), compte `admin` au mot de passe faible |
| **Détection** | Suricata (`1020001`, `1020002`) + logs sshd dans Loki |
| **Profil** | `light` |

## Objectif

Deviner un couple identifiant / mot de passe en essayant une petite liste de mots de passe courants. C'est l'attaque la plus fréquente contre un SSH exposé sur Internet : des milliers de tentatives par jour sur n'importe quel serveur public.

## Attaque

On utilise le script NSE `ssh-brute` de nmap avec deux listes volontairement minuscules (2 utilisateurs, 3 mots de passe) :

```bash
docker exec adlab-kali sh -c "printf 'root\nadmin\n' > /tmp/users.txt && printf '123456\nletmein\npassword123\n' > /tmp/pass.txt"
docker exec adlab-kali nmap -p 22 --script ssh-brute --script-args userdb=/tmp/users.txt,passdb=/tmp/pass.txt 10.10.20.12
```

Résultat attendu : `admin:password123 - Valid credentials`. Le compte `root` échoue toujours (`PermitRootLogin no`).

## Ce que la détection doit voir

| Source | Indicateur | Remarque |
|---|---|---|
| Suricata | Plus de 5 nouvelles connexions TCP/22 en 60 s depuis une même IP | Comportemental, indépendant de l'outil |
| Suricata | Bannière client SSH `libssh` / `libssh2` | Outils automatisés (nmap, hydra) ; un admin utilise OpenSSH |
| sshd | Série de `Failed password for ...` | IP source = routeur (SNAT) |
| sshd | `Accepted password for admin` **après** des échecs | **Compromission réussie** : c'est l'événement critique |

## Règles Suricata

```
alert tcp $EXTERNAL_NET any -> $HOME_NET 22 (msg:"LAB BRUTEFORCE SSH connexions repetees"; flow:to_server; flags:S,12; threshold:type both, track by_src, count 5, seconds 60; classtype:attempted-admin; sid:1020001; rev:1;)
alert ssh $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB BRUTEFORCE client SSH automatise (libssh)"; flow:established,to_server; ssh.software; content:"libssh"; nocase; classtype:attempted-admin; sid:1020002; rev:1;)
```

- SSH est **chiffré** : impossible de voir le mot de passe tenté. Suricata ne voit que le volume de connexions et la bannière en clair échangée avant le chiffrement (`SSH-2.0-libssh2_1.11.0`).
- `ssh.software` : *sticky buffer* sur la partie logicielle de cette bannière.

## Requêtes LogQL

```logql
# Échecs d'authentification par minute (à mettre en alerte au-delà d'un seuil)
sum by (service) (count_over_time({service="ssh-weak"} |= "Failed password" [1m]))

# Connexions réussies : à croiser avec les échecs juste avant
{service="ssh-weak"} |= "Accepted password"

# Comptes visés
{service="ssh-weak"} |= "Failed password" | regexp "for (invalid user )?(?P<user>\\S+) from" | line_format "{{.user}}"
```

## Remédiation

1. **Désactiver l'authentification par mot de passe** : `PasswordAuthentication no`, clés SSH uniquement.
2. **Bannir automatiquement** les IP après N échecs (fail2ban, `MaxAuthTries 3`, `PerSourcePenalties` d'OpenSSH ≥ 9.8).
3. **Supprimer les comptes et mots de passe par défaut**, imposer une politique de mots de passe.
4. **Ne pas exposer SSH** : VPN ou bastion, filtrage par IP source.
5. **MFA** sur les accès d'administration.

## Limites de la détection

- Un attaquant lent (1 essai / 15 min) passe sous le seuil de 5 connexions en 60 s.
- Une attaque **distribuée** (une IP par essai) contourne `track by_src` : il faut corréler côté logs (nombre d'échecs total par compte).
- Le *password spraying* (1 mot de passe sur beaucoup de comptes) génère peu d'échecs par compte : il faut compter par mot de passe tenté, ce que SSH ne journalise pas.
- La bannière client se modifie dans le code de l'outil.
