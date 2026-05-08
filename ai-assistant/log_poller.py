"""
Log Poller — Task 1: Log Ingestion
Polls /logs endpoint every N seconds, deduplicates entries by (timestamp + trace_id + message hash).
"""

import httpx
from typing import List, Dict, Set, Optional


class LogPoller:
    def __init__(self, base_url: str):
        self.base_url = base_url.rstrip("/")
        self._seen: Set[str] = set()

    def poll(self, trace_id: Optional[str] = None) -> List[Dict]:
        """Poll /logs and return only new (unseen) entries."""
        url = f"{self.base_url}/logs"
        if trace_id:
            url += f"?trace_id={trace_id}"

        try:
            response = httpx.get(url, timeout=10)
            response.raise_for_status()
            logs: List[Dict] = response.json()
        except httpx.ConnectError:
            print(f"[LogPoller] Cannot reach backend at {self.base_url} — is it running?")
            return []
        except Exception as e:
            print(f"[LogPoller] Error polling logs: {e}")
            return []

        new_logs = []
        for log in logs:
            key = self._log_key(log)
            if key not in self._seen:
                self._seen.add(key)
                new_logs.append(log)

        return new_logs

    def get_health(self) -> Dict:
        """Fetch /health to check service degradation."""
        try:
            response = httpx.get(f"{self.base_url}/health", timeout=5)
            response.raise_for_status()
            return response.json()
        except Exception:
            return {"status": "UNKNOWN", "services": {}}

    def _log_key(self, log: Dict) -> str:
        ts = log.get("timestamp", "")
        trace = log.get("trace_id", "")
        msg = log.get("message", "")[:80]
        error = log.get("error_type", "")
        return f"{ts}:{trace}:{error}:{msg}"
