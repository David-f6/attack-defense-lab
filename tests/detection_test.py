#!/usr/bin/env python3
"""Detection testing : rejoue chaque scénario depuis Kali et vérifie
que Suricata a levé les alertes attendues (lecture de eve.json).

Usage :
    python3 tests/detection_test.py            # tous les scénarios
    python3 tests/detection_test.py --only 02 03
    python3 tests/detection_test.py --list     # affiche le plan sans rien lancer

Code de sortie : 0 si toutes les détections attendues sont présentes, 1 sinon.
"""

from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

KALI = "adlab-kali"
SURICATA = "adlab-suricata"
EVE = "/var/log/suricata/eve.json"
REPORT = Path(__file__).resolve().parent.parent / "reports" / "detection-report.json"

DVWA = "http://10.10.20.10"
JUICE = "http://10.10.20.11:3000"
SSH_HOST = "10.10.20.12"


@dataclass
class Scenario:
    sid_prefix: str
    name: str
    technique: str
    commands: list[list[str]]
    expected_sids: list[int]
    log_check: tuple[str, str] | None = None  # (conteneur, motif attendu dans ses logs)
    results: dict = field(default_factory=dict)


SCENARIOS = [
    Scenario(
        "01",
        "Scan de ports et de services",
        "T1046",
        [
            ["nmap", "-sS", "-p", "1-1000", "10.10.20.10-12"],
            ["nmap", "-sV", "-sC", "-p", "80", "10.10.20.10"],
        ],
        [1010001, 1010002, 1010003],
    ),
    Scenario(
        "02",
        "Brute force SSH",
        "T1110.001",
        [
            [
                "sh",
                "-c",
                (
                    "printf 'root\\nadmin\\n' > /tmp/users.txt && "
                    "printf '123456\\nletmein\\npassword123\\n' > /tmp/pass.txt && "
                    "nmap -p 22 --script ssh-brute --script-args "
                    f"userdb=/tmp/users.txt,passdb=/tmp/pass.txt {SSH_HOST}"
                ),
            ]
        ],
        [1020001, 1020002],
        log_check=("adlab-ssh-weak", "Failed password"),
    ),
    Scenario(
        "03",
        "Injection SQL (Juice Shop)",
        "T1190",
        [
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                f"{JUICE}/rest/user/login",
                "-H",
                "Content-Type: application/json",
                "--data-raw",
                '{"email":"\' OR 1=1--","password":"x"}',
            ],
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-G",
                "--data-urlencode",
                "q=')) UNION SELECT 1--",
                f"{JUICE}/rest/products/search",
            ],
        ],
        [1030001, 1030002],
    ),
    Scenario(
        "04",
        "Cross-site scripting (Juice Shop)",
        "T1059.007",
        [
            [
                "curl",
                "-s",
                "-o",
                "/dev/null",
                "-G",
                "--data-urlencode",
                'q=<iframe src="javascript:alert(`xss`)">',
                f"{JUICE}/rest/products/search",
            ]
        ],
        [1040001, 1040002],
    ),
    Scenario(
        "05",
        "Découverte de contenu web (gobuster)",
        "T1595.003",
        [
            [
                "gobuster",
                "dir",
                "-q",
                "--no-error",
                "-t",
                "20",
                "-u",
                DVWA,
                "-w",
                "/usr/share/dirb/wordlists/common.txt",
            ]
        ],
        [1050001, 1050002],
    ),
    Scenario(
        "06",
        "Fichiers sensibles exposés (Juice Shop /ftp)",
        "T1083",
        [
            ["curl", "-s", "-o", "/dev/null", f"{JUICE}/ftp/"],
            ["curl", "-s", "-o", "/dev/null", f"{JUICE}/ftp/package.json.bak%2500.md"],
        ],
        [1060001, 1060002],
    ),
]


def run(cmd: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)


def container_running(name: str) -> bool:
    res = run(["docker", "inspect", "-f", "{{.State.Running}}", name], timeout=15)
    return res.returncode == 0 and res.stdout.strip() == "true"


def alerts_since(start: datetime) -> list[dict]:
    """Lit la fin de eve.json et renvoie les alertes postérieures à `start`."""
    res = run(["docker", "exec", SURICATA, "tail", "-n", "50000", EVE], timeout=60)
    alerts = []
    for line in res.stdout.splitlines():
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue  # ligne en cours d'écriture
        if event.get("event_type") != "alert":
            continue
        ts = datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%S.%f%z")
        if ts >= start:
            alerts.append(event)
    return alerts


def logs_contain(container: str, pattern: str, start: datetime) -> bool:
    res = run(["docker", "logs", "--since", start.isoformat(), container], timeout=30)
    return pattern in (res.stdout + res.stderr)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--only", nargs="+", metavar="NN", help="numéros de scénarios à jouer (ex. 01 03)")
    parser.add_argument("--wait", type=int, default=8, help="secondes d'attente après chaque scénario (défaut 8)")
    parser.add_argument("--list", action="store_true", help="affiche le plan de test sans rien exécuter")
    args = parser.parse_args()

    selected = [s for s in SCENARIOS if not args.only or s.sid_prefix in args.only]
    if not selected:
        print("Aucun scénario ne correspond à --only", file=sys.stderr)
        return 2

    if args.list:
        for s in selected:
            print(f"[{s.sid_prefix}] {s.name} ({s.technique}) -> SID attendus {s.expected_sids}")
            for cmd in s.commands:
                print(f"      $ {shlex.join(cmd)}")
        return 0

    for name in (KALI, SURICATA):
        if not container_running(name):
            print(f"❌ Conteneur {name} arrêté : lance d'abord 'make up'", file=sys.stderr)
            return 2

    failures = 0
    for s in selected:
        start = datetime.now(timezone.utc)
        print(f"\n▶ [{s.sid_prefix}] {s.name} ({s.technique})")
        for cmd in s.commands:
            print(f"   $ {shlex.join(cmd)}")
            run(["docker", "exec", KALI, *cmd])
        time.sleep(args.wait)  # laisse Suricata écrire eve.json

        seen = {a["alert"]["signature_id"]: a["alert"]["signature"] for a in alerts_since(start)}
        for sid in s.expected_sids:
            ok = sid in seen
            s.results[str(sid)] = ok
            failures += not ok
            label = seen.get(sid, "aucune alerte")
            print(f"   {'✅' if ok else '❌'} sid {sid} : {label}")
        if s.log_check:
            container, pattern = s.log_check
            ok = logs_contain(container, pattern, start)
            s.results[f"log:{pattern}"] = ok
            failures += not ok
            print(f"   {'✅' if ok else '❌'} log '{pattern}' dans {container}")

    total = sum(len(s.results) for s in selected)
    print(f"\nRésultat : {total - failures}/{total} détections confirmées")

    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(
        json.dumps(
            {
                "date": datetime.now(timezone.utc).isoformat(),
                "passed": total - failures,
                "total": total,
                "scenarios": [
                    {"id": s.sid_prefix, "name": s.name, "technique": s.technique, "results": s.results}
                    for s in selected
                ],
            },
            indent=2,
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"Rapport : {REPORT}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
