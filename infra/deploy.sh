#!/usr/bin/env bash
# XD-Scan one-shot deploy for project xd-audit (requires Blaze billing linked).
# Idempotent: safe to re-run. Usage: infra/deploy.sh [all|backend|frontend|guard]
set -euo pipefail

PROJECT=xd-audit
REGION=asia-southeast1
SERVICE=xdscan-backend
BILLING_ACCOUNT=REDACTED
BUDGET_AMOUNT=${BUDGET_AMOUNT:-130000VND}   # ~5 USD; billing account currency is VND
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
STEP=${1:-all}

gc() { gcloud --project "$PROJECT" "$@"; }

enable_apis() {
  gc services enable run.googleapis.com cloudbuild.googleapis.com artifactregistry.googleapis.com \
    secretmanager.googleapis.com firebasehosting.googleapis.com identitytoolkit.googleapis.com \
    firebaseappcheck.googleapis.com cloudfunctions.googleapis.com eventarc.googleapis.com \
    pubsub.googleapis.com cloudbilling.googleapis.com billingbudgets.googleapis.com
}

deploy_guard() {
  echo "== Budget kill switch (${BUDGET_AMOUNT}) =="
  local sa="budget-guard@${PROJECT}.iam.gserviceaccount.com"
  gc pubsub topics describe xdscan-budget >/dev/null 2>&1 || gc pubsub topics create xdscan-budget
  gc iam service-accounts describe "$sa" >/dev/null 2>&1 || \
    gc iam service-accounts create budget-guard --display-name="XD-Scan budget kill switch"
  # Least privilege: may only unlink billing from this project
  gcloud projects add-iam-policy-binding "$PROJECT" --member="serviceAccount:${sa}" \
    --role=roles/billing.projectManager --condition=None >/dev/null
  gc functions deploy xdscan-budget-guard --gen2 --runtime=python312 --region="$REGION" \
    --source="$ROOT/infra/budget-guard" --entry-point=stop_billing --trigger-topic=xdscan-budget \
    --service-account="$sa" --set-env-vars="TARGET_PROJECT_ID=${PROJECT}" \
    --max-instances=1 --memory=256Mi
  if ! gcloud billing budgets list --billing-account="$BILLING_ACCOUNT" \
       --format="value(displayName)" | grep -qx "xd-audit cap"; then
    gcloud billing budgets create --billing-account="$BILLING_ACCOUNT" \
      --display-name="xd-audit cap" --budget-amount="$BUDGET_AMOUNT" \
      --filter-projects="projects/${PROJECT}" \
      --threshold-rule=percent=0.5 --threshold-rule=percent=0.9 --threshold-rule=percent=1.0 \
      --notifications-rule-pubsub-topic="projects/${PROJECT}/topics/xdscan-budget"
  fi
}

deploy_backend() {
  echo "== Backend (Cloud Run) =="
  if ! gc secrets describe xdscan-api-key >/dev/null 2>&1; then
    openssl rand -hex 32 | tr -d '\n' | gc secrets create xdscan-api-key --data-file=-
  fi
  local runtime_sa
  runtime_sa="$(gcloud projects describe "$PROJECT" --format='value(projectNumber)')-compute@developer.gserviceaccount.com"
  gc secrets add-iam-policy-binding xdscan-api-key --member="serviceAccount:${runtime_sa}" \
    --role=roles/secretmanager.secretAccessor >/dev/null
  gc run deploy "$SERVICE" --source="$ROOT" --region="$REGION" \
    --allow-unauthenticated \
    --set-secrets=SCAN_API_KEY=xdscan-api-key:latest \
    --env-vars-file="$ROOT/infra/cloudrun.env.yaml" \
    --min-instances=0 --max-instances=2 --concurrency=10 \
    --cpu=1 --memory=512Mi --timeout=900
  # Keep only recent images so storage never accrues
  gc artifacts repositories set-cleanup-policies cloud-run-source-deploy \
    --location="$REGION" --policy="$ROOT/infra/ar-cleanup.json" --no-dry-run || true
  gc run services describe "$SERVICE" --region="$REGION" --format='value(status.url)'
}

deploy_frontend() {
  echo "== Frontend (Firebase Hosting) =="
  (cd "$ROOT/frontend" && npm ci && npm run build)
  (cd "$ROOT" && npx -y firebase-tools@13 deploy --only hosting --project "$PROJECT")
}

case "$STEP" in
  all) enable_apis; deploy_guard; deploy_backend; deploy_frontend ;;
  guard) enable_apis; deploy_guard ;;
  backend) deploy_backend ;;
  frontend) deploy_frontend ;;
  *) echo "Usage: $0 [all|backend|frontend|guard]"; exit 1 ;;
esac
