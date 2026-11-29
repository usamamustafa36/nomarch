.PHONY: install backend gateway agent frontend test

install:
	python3 -m venv .venv
	.venv/bin/pip install -e shared/ -e backend/ -e gateway/ -e agent/

backend:
	cd backend && ../.venv/bin/uvicorn app.main:app --reload --port 8000

gateway:
	cd gateway && POLICIES_DIR=../policies ../.venv/bin/python -m gateway.main

agent-once:
	cd agent && ../.venv/bin/python -m agent.main --once -v

test:
	.venv/bin/pytest tests/ -v

frontend:
	cd frontend && npm install && npm run dev
