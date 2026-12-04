# Tutos pas à pas

Les fiches de `scenarios/` décrivent **ce que la détection doit voir** pour chaque
technique. Ces tutos-ci sont le parcours inverse : **le point de vue de
l'attaquant**, cible par cible, pour apprendre à manipuler le lab soi-même.

Chaque tuto suit le même plan :

1. **Prérequis** — l'état du lab et la place dans Kali.
2. **Reconnaissance** — comment on découvre la cible.
3. **Exploitation** — les étapes d'attaque, commentées.
4. **Ce que la défense voit** — les requêtes Grafana/Loki correspondantes.
5. **Remédiation** — comment on corrigerait la faille en vrai.

> ⚠️ Usage strictement local et éducatif. Ces techniques ne doivent viser
> que les cibles de ce lab, sur ta propre machine.

| Cible | Tuto | Techniques travaillées |
|---|---|---|
| DVWA (`10.10.20.10`) | [dvwa.md](dvwa.md) | Injection de commandes, post-exploitation |
| Juice Shop (`10.10.20.11`) | _à venir_ | SQLi, XSS, fichiers sensibles |
| ssh-weak (`10.10.20.12`) | _à venir_ | Brute force, accès initial |

## Toujours commencer ici

Ouvre un shell dans Kali (c'est de là que partent toutes les attaques) :

```bash
make shell          # équivaut à : docker compose exec kali bash
```

Vérifie que tu atteins bien les cibles à travers le routeur :

```bash
ping -c1 10.10.20.10        # DVWA
curl -s -o /dev/null -w '%{http_code}\n' http://10.10.20.10   # 302 attendu
```

Garde un deuxième onglet ouvert sur Grafana (http://127.0.0.1:3000,
**Explore → Loki**) : tu verras les attaques apparaître en direct.

## Modules avancés

- [Module 1 — Détection hôte avec Falco](../falco.md) : attraper l'injection de
  commandes au niveau des appels système, là où l'IDS réseau est aveugle.
