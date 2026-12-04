# =====================================================================
# attack-defense-lab - point d'entrée unique du lab
#   make help              liste les commandes
#   make up PROFILE=full   lance le profil complet
# =====================================================================
SHELL := /bin/bash
.DEFAULT_GOAL := help

# Charge .env s'il existe (BIND_ADDR, GRAFANA_PORT, LAB_PROFILE...)
-include .env

PROFILE ?= $(or $(LAB_PROFILE),light)
COMPOSE := docker compose --profile $(PROFILE)

.PHONY: help check env up down reset ps logs shell test

help: ## Affiche cette aide
	@grep -E '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | \
	  awk 'BEGIN {FS = ":.*## "}; {printf "  \033[36m%-8s\033[0m %s\n", $$1, $$2}'
	@echo "  Profil actuel : $(PROFILE)   (ex. make up PROFILE=full)"

check: ## Vérifie les prérequis (Docker, Compose, mémoire, emplacement)
	@command -v docker >/dev/null || { echo "❌ docker introuvable : Docker Desktop > Settings > Resources > WSL integration"; exit 1; }
	@docker info >/dev/null 2>&1 || { echo "❌ le démon Docker ne répond pas : lance Docker Desktop"; exit 1; }
	@docker compose version >/dev/null 2>&1 || { echo "❌ Docker Compose v2 absent"; exit 1; }
	@echo "✅ $$(docker compose version)"
	@gb=$$(( $$(docker info --format '{{.MemTotal}}') / 1024 / 1024 / 1024 )); \
	  if [ $$gb -lt 6 ]; then echo "⚠️  Docker n'a que $${gb} Go : profil light uniquement"; \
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

up: env ## Lance le lab (PROFILE=light|full)
	$(COMPOSE) up -d --build
	@echo "Grafana : http://$(BIND_ADDR):$(GRAFANA_PORT)"

down: ## Arrête le lab (les données sont conservées)
	docker compose --profile full down

reset: ## Détruit tout (conteneurs, volumes, réseaux) puis relance
	docker compose --profile full down -v --remove-orphans
	$(MAKE) up

ps: ## État des conteneurs
	docker compose --profile full ps

logs: ## Logs en continu (ex. make logs s=suricata)
	$(COMPOSE) logs -f --tail=100 $(s)

shell: ## Ouvre un shell dans le conteneur Kali
	docker compose exec kali bash

test: ## Rejoue les scénarios et vérifie les alertes (ARGS="--only 03")
	python3 tests/detection_test.py $(ARGS)
