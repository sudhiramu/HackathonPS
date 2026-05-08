"""
RCA Generator — Task 3: Automated RCA Generation
Calls Claude API to produce human-readable Root Cause Analysis,
impact assessment, recommended fixes, and confidence scores.
Output format matches the problem statement example exactly.
"""

import json
import re
from typing import Dict

import anthropic

_SYSTEM_PROMPT = """You are an expert SRE (Site Reliability Engineer) AI assistant.
You analyse structured JSON logs from a Java Spring Boot e-commerce microservices system and generate precise, human-readable incident analysis.

The system has three services: OrderService, PaymentService, InventoryService.

Known bug patterns:
- GATEWAY_TIMEOUT → missing idempotency key on payment gateway calls; retries cause duplicate charges
- DUPLICATE_PAYMENT_DETECTED → client retried after gateway timeout; two payment records exist for same order
- ORDER_UPDATE_FAILURE → payment saved but order status not updated (missing @Transactional wrapping both operations)
- NEGATIVE_STOCK → race condition: non-atomic check-then-act on inventory reservation allows overselling
- INCONSISTENT_STATE → order saved in CREATED state before inventory reservation; no compensating transaction
- CONFIRM_NOTIFICATION_FAILED → MDC trace context not propagated to async thread
- ASYNC_TRACE_LOSS → background job spawned without copying MDC context; logs appear with trace_id=unknown

You MUST produce output in EXACTLY this format (no extra text before or after):

Root Cause Analysis (RCA)
[Write 2-3 sentences explaining what failed and why, in plain English. Reference actual values from the logs like orderId, service names, error types.]

The most likely cause is:
- [specific technical cause 1]
- [specific technical cause 2]
- [specific technical cause 3]

Impact
- [business/user impact 1]
- [technical impact 2]
- [risk impact 3]

Recommended Fix
- [specific code-level fix 1 referencing the Java class from the log if available]
- [specific fix 2]
- [specific fix 3]

Confidence Score
RCA Confidence: [integer between 70-95]%
Detection Confidence: [integer between 80-97]%"""


class RCAGenerator:
    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)

    def generate(self, incident: Dict) -> Dict:
        """Call Claude API to generate RCA for an incident. Returns enriched incident dict."""
        logs_text = json.dumps(incident["logs"], indent=2)
        error_types = ", ".join(incident.get("all_error_types", [incident["primary_error"]]))

        user_prompt = f"""Analyse the following structured logs and generate the incident analysis.

Incident ID: {incident['incident_id']}
Primary Error: {incident['primary_error']}
All Error Types: {error_types}
Service: {incident['service']}
Trace ID: {incident['trace_id']}
Severity: {incident['severity']}

Log entries ({len(incident['logs'])} total):
{logs_text}

Generate the Root Cause Analysis in the exact format specified."""

        try:
            message = self.client.messages.create(
                model="claude-sonnet-4-6",
                max_tokens=1024,
                system=_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
            )
            rca_raw = message.content[0].text.strip()
        except Exception as e:
            print(f"[RCAGenerator] Claude API error: {e}")
            rca_raw = self._fallback_rca(incident)

        rca_confidence, detection_confidence = self._extract_confidence(rca_raw)

        return {
            **incident,
            "rca_text": rca_raw,
            "rca_confidence": rca_confidence,
            "detection_confidence": detection_confidence,
        }

    def _extract_confidence(self, text: str):
        rca_match = re.search(r"RCA Confidence:\s*(\d+)%", text)
        det_match = re.search(r"Detection Confidence:\s*(\d+)%", text)
        rca_conf = int(rca_match.group(1)) if rca_match else 82
        det_conf = int(det_match.group(1)) if det_match else 88
        return rca_conf, det_conf

    def _fallback_rca(self, incident: Dict) -> str:
        """Minimal RCA when Claude API is unavailable."""
        error = incident["primary_error"]
        service = incident["service"]
        fallbacks = {
            "GATEWAY_TIMEOUT": (
                "The payment gateway did not respond within the SLA window. "
                "Client retries without idempotency keys are creating duplicate payment records.",
                ["Missing idempotency key on gateway request", "No retry deduplication logic", "Gateway SLA breach"],
                ["Duplicate charges billed to customers", "Revenue reconciliation errors", "Customer trust impact"],
                ["Add idempotency key (hash of orderId) to gateway calls in PaymentService", "Return existing result on duplicate key", "Implement exponential backoff on retry"],
            ),
            "DUPLICATE_PAYMENT_DETECTED": (
                f"Multiple payment records were created for the same order in {service}. "
                "This is caused by retrying /pay without an idempotency key after a gateway timeout.",
                ["No idempotency key on payment gateway calls", "Retry on timeout creates second charge", "No duplicate detection before charge"],
                ["Customer double-charged", "Financial reconciliation errors", "Potential regulatory compliance risk"],
                ["Add idempotency key = SHA256(orderId) to PaymentService gateway call", "Check for existing payment before processing", "Store idempotency key with payment record"],
            ),
            "ORDER_UPDATE_FAILURE": (
                f"Payment was saved in {service} but the corresponding order status was not updated to PAID. "
                "This orphaned payment creates a state inconsistency between the payment and order records.",
                ["No @Transactional wrapper around payment save + order update", "Order status update fails silently after payment", "No rollback on partial write failure"],
                ["Orders stuck in RESERVED state despite successful payment", "Customers see wrong order status", "Manual reconciliation required"],
                ["Wrap PaymentService.processPayment() in @Transactional", "Roll back payment insert if order update fails", "Add compensating transaction to detect and fix orphaned payments"],
            ),
            "NEGATIVE_STOCK": (
                f"A race condition in {service} caused stock levels to go below zero. "
                "Two concurrent requests both read the same stock value and both successfully reserved the last unit.",
                ["Non-atomic check-then-act on stock reservation", "No pessimistic or optimistic locking", "Concurrent reads bypass stock guard"],
                ["Inventory overselling — orders accepted for out-of-stock items", "Fulfillment failures downstream", "Manual inventory correction required"],
                ["Use atomic DB decrement: UPDATE inventory SET stock=stock-1 WHERE stock > 0", "Add pessimistic lock (@Lock(PESSIMISTIC_WRITE)) in InventoryService", "Add negative stock alert trigger"],
            ),
            "INCONSISTENT_STATE": (
                f"An order was persisted in CREATED state in {service} before the inventory reservation completed. "
                "When reservation failed, no compensating transaction rolled back the order creation.",
                ["Order saved before inventory reservation succeeds", "No saga pattern or compensating transaction", "Missing rollback on reservation failure"],
                ["Orders stuck in CREATED state indefinitely", "Inventory not reserved but order exists", "Customer sees order created but unfulfillable"],
                ["Implement saga: reserve inventory first, then save order in RESERVED state atomically", "Add compensating transaction to cancel order on reservation failure", "Use @Transactional across order create + inventory reserve"],
            ),
        }
        data = fallbacks.get(error, (
            f"{service} encountered {error}.", ["Unknown root cause"], ["Service degradation"], ["Investigate logs"],
        ))
        rca_para, causes, impacts, fixes = data
        causes_text = "\n".join(f"- {c}" for c in causes)
        impacts_text = "\n".join(f"- {i}" for i in impacts)
        fixes_text = "\n".join(f"- {f}" for f in fixes)
        return f"""Root Cause Analysis (RCA)
{rca_para}

The most likely cause is:
{causes_text}

Impact
{impacts_text}

Recommended Fix
{fixes_text}

Confidence Score
RCA Confidence: 82%
Detection Confidence: 88%"""
