SHELL := /bin/sh

.PHONY: up down build bootstrap seed-admin test lint

up:
	docker compose up --build -d

down:
	docker compose down

build:
	docker compose build

bootstrap:
	docker compose run --rm api python -m vulnforge.db.bootstrap

seed-admin:
	docker compose run --rm api python /app/scripts/seed_admin.py --username admin --password 'ChangeMeNow123!' --role admin

test:
	docker compose run --rm api pytest -q

lint:
	docker compose run --rm api ruff check --config /app/pyproject.toml vulnforge /app/scripts /app/tests
	docker compose run --rm api mypy --config-file /app/pyproject.toml vulnforge
