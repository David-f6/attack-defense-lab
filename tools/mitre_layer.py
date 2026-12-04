#!/usr/bin/env python3
"""Génère le calque MITRE ATT&CK Navigator du lab à partir des règles de détection.

Sources lues :
  - detection/suricata/rules/local.rules : champ metadata "mitre_technique_id"
  - detection/sigma/rules/*.yml          : tags "attack.tXXXX"

Usage :
    python3 tools/mitre_layer.py           # écrit docs/mitre/attack-layer.json
    python3 tools/mitre_layer.py --check   # échoue si le calque commité n'est plus à jour (CI)
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SURICATA = ROOT / "detection/suricata/rules/local.rules"
SIGMA = ROOT / "detection/sigma/rules"
LAYER = ROOT / "docs/mitre/attack-layer.json"

RE_SID = re.compile(r"\bsid:(\d+);")
RE_MSG = re.compile(r'\bmsg:"([^"]+)";')
RE_TECH = re.compile(r"mitre_technique_id (T\d{4}(?:\.\d{3})?)")
RE_TITLE = re.compile(r"^title:\s*(.+)$", re.M)
RE_TAG = re.compile(r"^\s*-\s*attack\.(t\d{4}(?:\.\d{3})?)\s*$", re.M)


def collect() -> dict[str, list[str]]:
    """Renvoie {technique: [description de chaque détection qui la couvre]}."""
    coverage: dict[str, list[str]] = defaultdict(list)

    for line in SURICATA.read_text(encoding="utf-8").splitlines():
        if not line.startswith("alert "):
            continue
        sid, msg = RE_SID.search(line), RE_MSG.search(line)
        techniques = RE_TECH.findall(line)
        if not techniques:
            sys.exit(f"Règle Suricata sans mitre_technique_id : sid {sid.group(1) if sid else '?'}")
        for tech in techniques:
            coverage[tech].append(f"Suricata {sid.group(1)} : {msg.group(1)}")

    for path in sorted(SIGMA.glob("*.yml")):
        text = path.read_text(encoding="utf-8")
        title = RE_TITLE.search(text)
        for tech in RE_TAG.findall(text):
            coverage[tech.upper()].append(f"Sigma {path.stem} : {title.group(1) if title else path.stem}")

    return dict(sorted(coverage.items()))


def build_layer(coverage: dict[str, list[str]]) -> dict:
    top = max(len(v) for v in coverage.values())
    return {
        "name": "attack-defense-lab : couverture de détection",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "domain": "enterprise-attack",
        "description": "Techniques couvertes par les règles Suricata et Sigma du lab. "
        "Score = nombre de détections. Généré par tools/mitre_layer.py, ne pas éditer à la main.",
        "sorting": 3,
        "hideDisabled": False,
        "techniques": [
            {
                "techniqueID": tech,
                "score": len(rules),
                "comment": " | ".join(rules),
                "enabled": True,
                "showSubtechniques": True,
            }
            for tech, rules in coverage.items()
        ],
        "gradient": {"colors": ["#c6e5ff", "#1f6fd1"], "minValue": 0, "maxValue": top},
        "legendItems": [{"label": "Technique détectée par le lab", "color": "#1f6fd1"}],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#205b8f",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true", help="vérifie que le calque commité est à jour")
    args = parser.parse_args()

    coverage = collect()
    content = json.dumps(build_layer(coverage), indent=2, ensure_ascii=False) + "\n"

    if args.check:
        if not LAYER.exists() or LAYER.read_text(encoding="utf-8") != content:
            print("❌ docs/mitre/attack-layer.json n'est pas à jour : lance 'make mitre' et commite", file=sys.stderr)
            return 1
        print(f"✅ Calque MITRE à jour ({len(coverage)} techniques)")
        return 0

    LAYER.parent.mkdir(parents=True, exist_ok=True)
    LAYER.write_text(content, encoding="utf-8")
    print(f"✅ {LAYER.relative_to(ROOT)} : {len(coverage)} techniques")
    for tech, rules in coverage.items():
        print(f"   {tech:<10} {len(rules)} détection(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
