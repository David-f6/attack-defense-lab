# =====================================================================
# attack-defense-lab - point d'entrée unique du lab
#   make help   liste les commandes
# =====================================================================
SHELL := /bin/bash
.DEFAULT_GOAL := help

# Charge .env s'il existe (BIND_ADDR, GRAFANA_PORT...)
-include .env

COMPOSE := docker compose

.PHONY: et et-off help check env up down reset ps logs shell test sigma mitre

help: ## Affiche cette aide
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-8s\033[0m %s\n", $$1, $$2}'

check: ## Vérifie les prérequis (Docker, Compose, mémoire, emplacement)
	@command -v docker >/dev/null || { echo "❌ docker introuvable : Docker Desktop > Settings > Resources > WSL integration"; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "❌ le démon Docker ne répond pas : lance Docker Desktop"; exit 1; }
	@docker compose version >/dev/null 2>&1 || { echo "❌ Docker Compose v2 absent"; exit 1; }
	@echo "✅ $$(docker compose version)"
	@gb=$$(( $$(docker info --format '{{.MemTotal}}') / 1024 / 1024 / 1024 )); \
	  if [ $$gb -lt 4 ]; then echo "⚠️  Docker n'a que $${gb} Go : 4 Go minimum conseillés"; \
	  else echo "✅ Mémoire allouée à Docker : $${gb} Go"; fi
	@case "$$PWD" in /mnt/*) echo "⚠️  Repo sous /mnt/ (disque Windows) : lent, déplace-le dans ~";; \
	  *) echo "✅ Repo dans le système de fichiers WSL";; esac
	@if [ -f .env ]; then echo "✅ .env présent"; else echo "⚠️  .env absent : lance 'make env'"; fi

env: ## Crée .env depuis .env.example avec des mots de passe aléatoires
	@if [ -f .env ]; then echo "ℹ️  .env existe déjà (supprime-le pour le régénérer)"; exit 0; fi; \
	  cp .env.example .env; \
	  while grep -q 'change-me' .env; do sed -i "0,/change-me/s//$$(openssl rand -hex 16)/" .env; done; \
	  chmod 600 .env; \
	  echo "✅ .env créé avec des mots de passe aléatoires"

up: env ## Construit et lance le lab
	$(COMPOSE) up -d --build
	@echo "Grafana : http://$(BIND_ADDR):$(GRAFANA_PORT)"

down: ## Arrête le lab (les données sont conservées)
	$(COMPOSE) down

reset: ## Détruit tout (conteneurs, volumes, réseaux) puis relance
	$(COMPOSE) down -v --remove-orphans
	$(MAKE) up

ps: ## État des conteneurs
	$(COMPOSE) ps

logs: ## Logs en continu (ex. make logs s=suricata)
	$(COMPOSE) logs -f --tail=100 $(s)

shell: ## Ouvre un shell dans le conteneur Kali
	docker compose exec kali bash

test: ## Rejoue les scénarios et vérifie les alertes (ARGS="--only 03")
	python3 tests/detection_test.py $(ARGS)

sigma: ## Convertit les règles Sigma en requêtes LogQL (pipx install sigma-cli)
	sigma convert -t loki -p detection/sigma/pipelines/adlab-loki.yml detection/sigma/rules/

mitre: ## Régénère la carte MITRE ATT&CK (docs/mitre/attack-layer.json)
	python3 tools/mitre_layer.py

et: ## Ajoute les règles Emerging Threats Open (des dizaines de milliers de règles)
	docker run --rm -v adlab-suricata-et:/var/lib/suricata --entrypoint suricata-update jasonish/suricata:8.0 --no-reload
	$(COMPOSE) -f docker-compose.yml -f docker-compose.et.yml up -d suricata

et-off: ## Revient aux seules règles du lab
	$(COMPOSE) up -d suricata
