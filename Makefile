DEV := docker compose -f docker-compose.yml -f compose.dev.yml

.PHONY: up down dev logs test test-analysis lint seed verify-audit lab-pcap demo rules-update

up:            ## Build and start the production-like stack on http://localhost:8088
	docker compose up -d --build

down:
	docker compose down

dev:           ## Hot-reload stack (Django runserver + Vite)
	$(DEV) up --build

logs:
	docker compose logs -f --tail=100

test:          ## Backend test suite against real PostgreSQL + Redis
	$(DEV) --profile test run --rm test

test-analysis: ## Pipeline tests that run the real Zeek/TShark/Suricata in the sandbox image
	$(DEV) --profile test run --rm test-analysis

lab-pcap:      ## Write the synthetic lab capture to ./lab/lab.pcap
	mkdir -p lab && chmod 777 lab
	docker compose run --rm --no-deps -v "$(CURDIR)/lab:/out" analysis-worker python manage.py generate_lab_pcap /out/lab.pcap

demo: lab-pcap ## Seed demo users and the guided demo investigation (DEMO_MODE=true)
	docker compose run --rm backend python manage.py seed_demo_users
	docker compose run --rm -v "$(CURDIR)/lab:/lab:ro" backend python manage.py seed_demo_investigation /lab/lab.pcap

rules-update:  ## Download ET Open into the suricata-rules volume (needs internet on the host)
	mkdir -p rules && curl -fsSL https://rules.emergingthreats.net/open/suricata-7.0.10/emerging.rules.tar.gz \
	  | tar -xz -C rules --strip-components=1 rules/
	docker volume create --label com.docker.compose.project=$(or $(COMPOSE_PROJECT_NAME),tracehound) \
	  --label com.docker.compose.volume=suricata-rules $(or $(COMPOSE_PROJECT_NAME),tracehound)_suricata-rules >/dev/null
	docker run --rm --network none -v $(or $(COMPOSE_PROJECT_NAME),tracehound)_suricata-rules:/dst \
	  -v "$(CURDIR)/rules:/src:ro" alpine:3.20 \
	  sh -c 'rm -f /dst/*.rules && cp /src/*.rules /dst/ && chmod 444 /dst/*.rules && ls /dst | wc -l'
	@echo "Rules installed. Re-run analysis on existing evidence to apply them."

lint:
	$(DEV) --profile test run --rm test ruff check --no-cache .

seed:          ## Create demo accounts (requires DEMO_MODE=true and DEMO_PASSWORD in .env)
	docker compose run --rm backend python manage.py seed_demo_users

verify-audit:  ## Recompute the audit hash chain
	docker compose exec backend python manage.py verify_audit_chain
