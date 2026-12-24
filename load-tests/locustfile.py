"""
Locust load test for the Multi-Tenant B2B SaaS Platform.

Run:
  LOCUST_API_KEY=org_live_... locust -f load-tests/locustfile.py --host http://localhost:3001
"""

import os
import random
from locust import HttpUser, task, between

WORKLOAD_API_KEY = os.environ.get("LOCUST_API_KEY", "")


class ApiKeyTenantUser(HttpUser):
    wait_time = between(0.01, 0.05)

    def _headers(self):
        return {
            "X-API-Key": WORKLOAD_API_KEY,
            "Content-Type": "application/json",
        }

    @task(8)
    def read_projects(self):
        with self.client.get("/projects", headers=self._headers(), catch_response=True) as resp:
            if resp.status_code in (200, 429):
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}")

    @task(2)
    def create_project(self):
        suffix = random.randint(100000, 999999)
        with self.client.post(
            "/projects",
            json={"name": f"Locust Project {suffix}"},
            headers=self._headers(),
            catch_response=True,
        ) as resp:
            if resp.status_code in (201, 429):
                resp.success()
            else:
                resp.failure(f"Unexpected status {resp.status_code}")
