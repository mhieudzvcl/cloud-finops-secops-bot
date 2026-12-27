.PHONY: install lint format security test coverage build-lambda scan-local tf-fmt tf-validate

PYTHON ?= python

install:
	$(PYTHON) -m pip install -e ".[dev]"

lint:
	ruff check src tests scripts
	ruff format --check src tests scripts

format:
	ruff format src tests scripts
	ruff check --fix src tests scripts

security:
	bandit -r src/ -c pyproject.toml

test:
	pytest

coverage:
	pytest --cov=src --cov-report=term-missing --cov-fail-under=85

build-lambda:
	$(PYTHON) scripts/build_lambda.py --output dist/cloudshield-lambda.zip

scan-local:
	$(PYTHON) -m src.cli --dry-run

tf-fmt:
	terraform fmt -check -recursive terraform test-fixtures

tf-validate:
	cd terraform/bootstrap && terraform init -backend=false && terraform validate
	cd terraform/environments/dev && terraform init -backend=false && terraform validate
	cd terraform/environments/prod && terraform init -backend=false && terraform validate
	cd test-fixtures && terraform init -backend=false && terraform validate
