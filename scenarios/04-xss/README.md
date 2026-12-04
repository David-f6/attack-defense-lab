# Scénario 04 : cross-site scripting (XSS)

| | |
|---|---|
| **Tactique MITRE ATT&CK** | Execution (TA0002) |
| **Technique** | [T1059.007 - Command and Scripting Interpreter: JavaScript](https://attack.mitre.org/techniques/T1059/007/) |
| **Faiblesse** | CWE-79 (XSS), OWASP Top 10 A03 |
| **Attaquant** | `kali` (10.10.10.10) |
| **Cible** | Juice Shop (10.10.20.11:3000), recherche de produits |
| **Détection** | Suricata (`1040001`, `1040002`) + logs Juice Shop |
| **Profil** | `light` |

## Objectif

Injecter du code JavaScript qui s'exécutera **dans le navigateur d'une victime** qui ouvre un lien piégé : vol de session, actions à sa place, faux formulaire. Le serveur n'est pas compromis, ce sont ses utilisateurs qui le sont.

## Attaque

Le champ de recherche de Juice Shop affiche la saisie sans l'échapper. La charge utile classique :

```bash
docker exec adlab-kali curl -s -G \
  --data-urlencode 'q=<iframe src="javascript:alert(`xss`)">' \
  http://10.10.20.11:3000/rest/products/search
```

`curl` ne fait qu'envoyer la requête : il n'exécute pas de JavaScript. Pour **voir** l'exécution, il faudrait ouvrir `http://<juice-shop>/#/search?q=<charge>` dans un navigateur (non exposé dans ce lab, par isolation). Pour la détection, seule la requête compte.

## Ce que la détection doit voir

| Source | Indicateur |
|---|---|
| Suricata | Balise active (`<script`, `<iframe`, `<svg`, `<img`) dans l'URI décodée |
| Suricata | Schéma `javascript:` dans l'URI |
| Juice Shop | `GET /rest/products/search?q=%3ciframe...` (encodé dans les logs) |

## Règles Suricata

```
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB WEB XSS balise HTML active dans l'URI"; flow:established,to_server; http.uri; pcre:"/<\s*(script|iframe|svg|img|body)\b/i"; classtype:web-application-attack; sid:1040001; rev:1;)
alert http $EXTERNAL_NET any -> $HOME_NET any (msg:"LAB WEB XSS schema javascript: dans l'URI"; flow:established,to_server; http.uri; content:"javascript:"; nocase; classtype:web-application-attack; sid:1040002; rev:1;)
```

- `http.uri` est **normalisée** : `%3c` redevient `<` avant la comparaison. Sans normalisation, il faudrait écrire une règle par encodage.
- `\b` (frontière de mot) évite de déclencher sur `<imgur` ou `<bodyguard`.

## Requêtes LogQL

```logql
# Balises HTML encodées dans les URL de Juice Shop
{job="juice-shop"} |~ "(?i)%3c(script|iframe|svg|img)"

# Schéma javascript: (encodé %3a)
{job="juice-shop"} |~ "(?i)javascript(%3a|:)"
```

## Remédiation

1. **Encoder les sorties** selon le contexte (HTML, attribut, JavaScript, URL). Les frameworks modernes le font par défaut ; le problème vient des contournements (`bypassSecurityTrustHtml` dans Angular, `innerHTML`, `dangerouslySetInnerHTML`).
2. **Content-Security-Policy** stricte : interdit `javascript:` et les scripts inline, limite les sources.
3. Cookies de session **`HttpOnly`** (inaccessibles au JavaScript) et `SameSite`.
4. **Valider les entrées** (liste blanche de caractères pour une recherche).

## Limites de la détection

- Les **XSS stockées** passent souvent par un corps POST ou JSON : il faudrait inspecter `http.request_body` aussi.
- Les **XSS DOM** (après le `#` de l'URL) ne sont **jamais envoyées au serveur** : ni l'IDS ni les logs ne les voient.
- Les variantes d'évasion sont nombreuses : `<svg/onload=...>`, entités HTML, casse mixte, double encodage.
