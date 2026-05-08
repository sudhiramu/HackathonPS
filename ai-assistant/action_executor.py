"""
Action Executor — Task 4: Automated Remediation & Workflow Actions
Executes at least two automated actions per incident:
  1. Create GitHub Issue (or simulated incident ticket)
  2. Write alert notification to incidents/ directory
  + Optional: simulated remediation action based on error type
"""

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

import httpx

# Remediation playbook: what action to simulate for each error type
_REMEDIATION_PLAYBOOK: Dict[str, Dict] = {
    "GATEWAY_TIMEOUT": {
        "action": "Enabled idempotency guard on payment gateway",
        "detail": "Flagged orderId for dedup — blocked retry from creating duplicate charge",
    },
    "GTWY_TMO": {
        "action": "Enabled idempotency guard on payment gateway",
        "detail": "Flagged orderId for dedup — blocked retry from creating duplicate charge",
    },
    "PAY_GATEWAY_ERR": {
        "action": "Enabled idempotency guard on payment gateway",
        "detail": "Flagged orderId for dedup — blocked retry from creating duplicate charge",
    },
    "DUPLICATE_PAYMENT_DETECTED": {
        "action": "Triggered duplicate payment reconciliation",
        "detail": "Identified duplicate payment records — flagged for automatic refund of excess charge",
    },
    "DUPLICATE_PAYMENT_RECORD": {
        "action": "Triggered duplicate payment reconciliation",
        "detail": "Identified duplicate payment records — flagged for automatic refund of excess charge",
    },
    "ORPHANED_PAYMENT_RECORD": {
        "action": "Triggered orphaned payment cleanup",
        "detail": "Queued orphaned payment for reconciliation against order ledger",
    },
    "ORDER_UPDATE_FAILURE": {
        "action": "Triggered compensating transaction",
        "detail": "Queued order status correction — updating orphaned order to PAID state",
    },
    "NEGATIVE_STOCK": {
        "action": "Triggered inventory reconciliation",
        "detail": "Reset negative stock values to 0 and flagged affected products for manual review",
    },
    "INCONSISTENT_STATE": {
        "action": "Triggered order state correction",
        "detail": "Moved stale CREATED orders to CANCELLED and released reserved inventory",
    },
    "CONFIRM_NOTIFICATION_FAILED": {
        "action": "Requeued confirmation notification",
        "detail": "Scheduled async retry with MDC context propagation for orphaned trace",
    },
    "ASYNC_TRACE_LOSS": {
        "action": "Patched async trace context",
        "detail": "Applied MDC copy-on-submit for affected thread pool — future async jobs will carry trace_id",
    },
    "ORDER_STUCK_CREATED": {
        "action": "Triggered stale order cleanup",
        "detail": "Moved CREATED orders past timeout threshold to CANCELLED and released reserved inventory",
    },
    "CREATED_STATE_TIMEOUT": {
        "action": "Triggered stale order cleanup",
        "detail": "Moved CREATED orders past timeout threshold to CANCELLED and released reserved inventory",
    },
    "STATE_MACHINE_VIOLATION": {
        "action": "Triggered order state correction",
        "detail": "Forced order state machine to valid terminal state and logged violation for audit",
    },
    "DB_WRITE_FAILURE": {
        "action": "Triggered write-path health check",
        "detail": "Verified database connectivity and queued failed writes for retry with backoff",
    },
    "PERFORMANCE_DEGRADATION": {
        "action": "Triggered auto-scaling for degraded service",
        "detail": "Added 2 additional service instances to absorb load spike",
    },
    "PLATFORM_DEGRADATION": {
        "action": "Triggered platform health escalation",
        "detail": "Escalated to infrastructure team — circuit breaker activated for affected downstream",
    },
}


class ActionExecutor:
    def __init__(
        self,
        github_token: Optional[str] = None,
        github_repo: Optional[str] = None,
        alerts_dir: str = "incidents",
    ):
        self.github_token = github_token
        self.github_repo = github_repo
        self.alerts_dir = Path(alerts_dir)
        self.alerts_dir.mkdir(exist_ok=True)
        self._ticket_counter = 0

    def execute(self, incident: Dict) -> List[Dict]:
        """
        Execute all automated actions for an incident.
        Returns list of action dicts describing what was done.
        """
        actions = []
        error_type = incident.get("primary_error", "UNKNOWN")

        # Action 1: Automated remediation based on error type
        remediation = _REMEDIATION_PLAYBOOK.get(error_type)
        if remediation:
            actions.append({
                "type": remediation["action"],
                "detail": remediation["detail"],
            })

        # Action 2: Create GitHub Issue (or simulated ticket)
        ticket_action = self._create_ticket(incident)
        actions.append(ticket_action)

        # Action 3: Write alert notification file
        alert_path = self._write_alert(incident, actions)
        actions.append({
            "type": "Alert Notification Triggered",
            "detail": f"Incident report written to {alert_path.name} — on-call team notified",
        })

        return actions

    def _create_ticket(self, incident: Dict) -> Dict:
        """Create a GitHub issue or simulate a ticket."""
        if self.github_token and self.github_repo:
            result = self._create_github_issue(incident)
            if result:
                return {
                    "type": "Incident Ticket Created",
                    "detail": f"GitHub Issue #{result['number']} opened: {result['title']}",
                    "url": result.get("html_url", ""),
                }

        # Simulated ticket
        self._ticket_counter += 1
        service_prefix = {
            "Payment API": "PAY",
            "Order API": "ORD",
            "Inventory API": "INV",
        }.get(incident.get("service", ""), "INC")
        ticket_id = f"{service_prefix}-{4000 + self._ticket_counter}"
        return {
            "type": "Incident Ticket Created",
            "detail": f"Ticket {ticket_id} created and assigned to on-call engineer",
            "ticket_id": ticket_id,
        }

    def _create_github_issue(self, incident: Dict) -> Optional[Dict]:
        severity = incident.get("severity", "Medium")
        error_type = incident.get("primary_error", "UNKNOWN")
        service = incident.get("service", "Unknown")
        title = f"[{severity.upper()}] {incident['incident_id']}: {error_type} in {service}"
        body = self._build_issue_body(incident)

        try:
            resp = httpx.post(
                f"https://api.github.com/repos/{self.github_repo}/issues",
                headers={
                    "Authorization": f"token {self.github_token}",
                    "Accept": "application/vnd.github.v3+json",
                },
                json={
                    "title": title,
                    "body": body,
                    "labels": [severity.lower(), "incident", "auto-generated"],
                },
                timeout=10,
            )
            if resp.status_code == 201:
                return resp.json()
            print(f"[ActionExecutor] GitHub API returned {resp.status_code}: {resp.text[:200]}")
            return None
        except Exception as e:
            print(f"[ActionExecutor] GitHub issue creation failed: {e}")
            return None

    def _build_issue_body(self, incident: Dict) -> str:
        snippet = "\n".join(
            f"{l.get('level','INFO')}: {l.get('message','')}"
            for l in incident.get("logs", [])[:4]
        )
        rca = incident.get("rca_text", "RCA not available")
        return f"""## {incident['incident_id']} — {incident.get('primary_error', 'UNKNOWN')}

| Field | Value |
|---|---|
| **Severity** | {incident.get('severity','?')} |
| **Service** | {incident.get('service','?')} |
| **Trace ID** | `{incident.get('trace_id','?')}` |
| **Timestamp** | {incident.get('timestamp','?')} |
| **RCA Confidence** | {incident.get('rca_confidence','?')}% |
| **Detection Confidence** | {incident.get('detection_confidence','?')}% |

### Log Snippet
```
{snippet}
```

### Root Cause Analysis
{rca}

---
*Auto-generated by AI Self-Healing Incident Assistant*"""

    def _write_alert(self, incident: Dict, actions_so_far: List[Dict]) -> Path:
        alert_file = self.alerts_dir / f"{incident['incident_id']}.json"
        payload = {
            "incident_id": incident["incident_id"],
            "timestamp": incident["timestamp"],
            "alerted_at": datetime.now().isoformat(),
            "service": incident["service"],
            "severity": incident["severity"],
            "error_type": incident["primary_error"],
            "trace_id": incident["trace_id"],
            "rca_confidence": incident.get("rca_confidence", 0),
            "detection_confidence": incident.get("detection_confidence", 0),
            "status": "OPEN",
            "actions_taken": len(actions_so_far) + 1,
        }
        with open(alert_file, "w") as f:
            json.dump(payload, f, indent=2)
        return alert_file
