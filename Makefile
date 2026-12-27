.PHONY: install dev-api dev-web test lint typecheck eval check up down

install:
	uv sync --extra dev
	cd apps/web && npm install

dev-api:
	uv run uvicorn services.api.main:app --reload --host 127.0.0.1 --port 8000

dev-web:
	cd apps/web && npm run dev

test:
	uv run pytest

lint:
	uv run ruff check packages services evals tests

typecheck:
	uv run mypy packages services evals

eval:
	uv run python -m evals.run --seed 42 --runs 3

check: lint typecheck test
	cd apps/web && npm run build

up:
	docker compose up --build

down:
	docker compose down -v
