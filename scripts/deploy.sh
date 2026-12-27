#!/usr/bin/env bash
set -euo pipefail

# Turnkey deployment helper for CloudShield FinOps & SecOps Bot (Linux / macOS).
# Usage: ./scripts/deploy.sh <bootstrap|dev|prod|fixtures> <init|plan|apply|destroy> [--auto-approve]

TARGET="${1:-}"
ACTION="${2:-plan}"
AUTO_APPROVE="${3:-}"

if [[ ! "$TARGET" =~ ^(bootstrap|dev|prod|fixtures)$ ]]; then
  echo "Usage: $0 <bootstrap|dev|prod|fixtures> <init|plan|apply|destroy> [--auto-approve]" >&2
  exit 1
fi

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ZIP_PATH="${REPO_ROOT}/dist/cloudshield-lambda.zip"

case "$TARGET" in
  bootstrap) WORK_DIR="${REPO_ROOT}/terraform/bootstrap" ;;
  dev)       WORK_DIR="${REPO_ROOT}/terraform/environments/dev" ;;
  prod)      WORK_DIR="${REPO_ROOT}/terraform/environments/prod" ;;
  fixtures)  WORK_DIR="${REPO_ROOT}/test-fixtures" ;;
esac

if [[ "$TARGET" =~ ^(dev|prod)$ && "$ACTION" =~ ^(plan|apply)$ ]]; then
  echo "Building AWS Lambda ARM64 deployment package..."
  python3 "${REPO_ROOT}/scripts/build_lambda.py" --output "${ZIP_PATH}"
fi

echo "Running Terraform '${ACTION}' in ${WORK_DIR}"
cd "${WORK_DIR}"
terraform init

if [[ "$ACTION" == "init" ]]; then
  exit 0
fi

TF_ARGS=("${ACTION}")
if [[ "$TARGET" =~ ^(dev|prod)$ ]]; then
  TF_ARGS+=("-var=lambda_zip_path=${ZIP_PATH}")
fi
if [[ "$AUTO_APPROVE" == "--auto-approve" && "$ACTION" =~ ^(apply|destroy)$ ]]; then
  TF_ARGS+=("-auto-approve")
fi

terraform "${TF_ARGS[@]}"
