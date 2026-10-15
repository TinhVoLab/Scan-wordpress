"""Budget kill switch: unlinks billing from the project once spend reaches the budget.

Triggered by Cloud Billing budget notifications on Pub/Sub. Disabling billing stops
every paid service in the project (Cloud Run, Cloud Build...), which caps the bill.
Only safe because XD-Scan lives in its own project (xd-audit).
Re-enable afterwards with: gcloud billing projects link xd-audit --billing-account=<ID>
"""
import base64
import json
import os

import functions_framework
from googleapiclient import discovery

PROJECT_NAME = f"projects/{os.environ['TARGET_PROJECT_ID']}"


@functions_framework.cloud_event
def stop_billing(cloud_event):
    data = json.loads(base64.b64decode(cloud_event.data["message"]["data"]).decode("utf-8"))
    cost, budget = data["costAmount"], data["budgetAmount"]
    if cost < budget:
        print(f"Spend {cost} below budget {budget}; no action.")
        return

    billing = discovery.build("cloudbilling", "v1", cache_discovery=False)
    info = billing.projects().getBillingInfo(name=PROJECT_NAME).execute()
    if not info.get("billingEnabled"):
        print("Billing already disabled.")
        return

    billing.projects().updateBillingInfo(name=PROJECT_NAME, body={"billingAccountName": ""}).execute()
    print(f"Spend {cost} reached budget {budget}: billing disabled for {PROJECT_NAME}.")
