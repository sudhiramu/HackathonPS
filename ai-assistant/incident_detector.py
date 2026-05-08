"""
Incident Detector — Task 2: Incident Detection
Groups logs by trace_id, detects incidents from error patterns,
deduplicates alerts, and prioritises by severity.
"""

from collections import defaultdict
from datetime import datetime
from typing import Dict, List, Set, Tuple

# Severity priority (higher = more severe)
_SEVERITY_SCORE: Dict[str, int] = {
    # Critical (6) — financial integrity violations
    "DUPLICATE_PAYMENT_DETECTED": 6,
    "DUPLICATE_PAYMENT_RECORD": 6,
    "ORPHANED_PAYMENT_RECORD": 6,
    "PAID_AFTER_CANCEL": 6,
    "SETTLEMENT_AUDIT_MISMATCH": 6,
    # High (5) — data consistency errors
    "ORDER_UPDATE_FAILURE": 5,
    "PAY_PARTIAL_WRITE": 5,
    "PARTIAL_COMMIT": 5,
    "DB_WRITE_FAILURE": 5,
    "STATE_MACHINE_VIOLATION": 5,
    "RECON_STATE_MISMATCH": 5,
    # High (4) — inventory / stock errors
    "NEGATIVE_STOCK": 4,
    "STOCK_BELOW_ZERO": 4,
    "INV_COUNTER_UNDERFLOW": 4,
    "INCONSISTENT_STATE": 4,
    "ORDER_STUCK_CREATED": 4,
    "CREATED_STATE_TIMEOUT": 4,
    "ORDER_STATE_MISMATCH": 4,
    "ORDER_STATE_CONFLICT": 4,
    # Medium (3) — service failures / timeouts
    "GATEWAY_TIMEOUT": 3,
    "GTWY_TMO": 3,
    "PAY_GATEWAY_ERR": 3,
    "PAYMENT_GATEWAY_UNAVAILABLE": 3,
    "PAYMENT_SVC_TIMEOUT": 3,
    "PAYMENT_TIMEOUT": 3,
    "PAYMENT_RETRY_FAILED": 3,
    "INV_SVC_TIMEOUT": 3,
    "INV_HOLD_TIMEOUT": 3,
    "INV_TIMEOUT": 3,
    "DOWNSTREAM_UNAVAILABLE": 3,
    "PLATFORM_CIRCUIT_OPEN": 3,
    "RESERVATION_PHASE_FAILURE": 3,
    "INV_PHASE_INCOMPLETE": 3,
    "INV_RESERVATION_INCOMPLETE": 3,
    "STOCK_HOLD_FAILED": 3,
    "UNEXPECTED_ORDER_STATUS": 3,
    "UNEXPECTED_PAYMENT_STATE": 3,
    "PERFORMANCE_DEGRADATION": 3,
    "PLATFORM_DEGRADATION": 3,
    # Low (2) — warnings / degraded conditions
    "CONFIRM_NOTIFICATION_FAILED": 2,
    "STALE_ORDER_DETECTED": 2,
    "AUDIT_STALE_ORDERS": 2,
    "RECON_UNFULFILLED_RESERVATION": 2,
    "PARTIAL_RESERVATION": 2,
    "STOCK_LEVEL_ANOMALY": 2,
    "HIGH_RESERVATION_RATIO": 2,
    "LOW_STOCK_ALERT": 2,
    "NULL_USER_ID": 2,
    "ORDER_PIPELINE_STALL": 2,
    "ORDER_SYNC_FAILURE": 2,
    "SESSION_CLEANUP_SLOW": 2,
    "FULFILLMENT_DISPATCH_ANOMALY": 2,
    # Low (1) — informational / trace issues
    "ASYNC_TRACE_LOSS": 1,
    "WAREHOUSE_DELAY": 1,
    "RELEASE_DEFERRED": 1,
    "STOCK_THRESHOLD_BREACH": 1,
}

_SEVERITY_LABEL: Dict[int, str] = {
    6: "Critical",
    5: "High",
    4: "High",
    3: "Medium",
    2: "Low",
    1: "Low",
}

_SERVICE_LABELS: Dict[str, str] = {
    "PaymentService": "Payment API",
    "OrderService": "Order API",
    "InventoryService": "Inventory API",
}


class IncidentDetector:
    def __init__(self):
        self._incident_counter = 0
        # Key: (trace_id, primary_error) — avoids re-alerting same incident
        self._seen_incident_keys: Set[Tuple[str, str]] = set()

    def detect(self, logs: List[Dict]) -> List[Dict]:
        """
        Given a batch of new log entries, return a list of deduplicated incidents.
        Each incident groups all related log lines by trace_id.
        """
        # Step 1: keep only WARN/ERROR logs that carry an error_type
        actionable = [
            l for l in logs
            if l.get("level") in ("WARN", "ERROR") and l.get("error_type")
        ]

        if not actionable:
            return []

        # Step 2: group by trace_id
        by_trace: Dict[str, List[Dict]] = defaultdict(list)
        for log in actionable:
            by_trace[log.get("trace_id", "unknown")].append(log)

        incidents = []
        for trace_id, trace_logs in by_trace.items():
            error_types = [l["error_type"] for l in trace_logs if l.get("error_type")]
            if not error_types:
                continue

            # Pick the highest-severity error as primary
            primary_error = max(error_types, key=lambda e: _SEVERITY_SCORE.get(e, 0))
            score = _SEVERITY_SCORE.get(primary_error, 0)
            severity = _SEVERITY_LABEL.get(score, "Medium")

            # Deduplication: same trace + same primary error = same incident
            key = (trace_id, primary_error)
            if key in self._seen_incident_keys:
                continue
            self._seen_incident_keys.add(key)

            self._incident_counter += 1
            incident_id = f"INC-2026-{self._incident_counter:03d}"

            # Use the earliest timestamp from this trace
            timestamps = [l.get("timestamp", "") for l in trace_logs if l.get("timestamp")]
            timestamp = min(timestamps) if timestamps else datetime.now().isoformat()

            # Identify the originating service
            service_raw = trace_logs[0].get("service", "Unknown")
            service = _SERVICE_LABELS.get(service_raw, service_raw)

            incidents.append({
                "incident_id": incident_id,
                "trace_id": trace_id,
                "timestamp": timestamp,
                "primary_error": primary_error,
                "all_error_types": list(set(error_types)),
                "severity": severity,
                "service": service,
                "service_raw": service_raw,
                "logs": sorted(trace_logs, key=lambda l: l.get("timestamp", "")),
            })

        # Sort by severity descending so critical incidents are processed first
        incidents.sort(key=lambda i: _SEVERITY_SCORE.get(i["primary_error"], 0), reverse=True)
        return incidents
