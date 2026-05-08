"""
REST API Server — exposes incidents and serves the web dashboard.
"""

from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse

app = FastAPI(
    title="AI Self-Healing Incident Assistant",
    version="1.0.0",
    description="Detects incidents, performs RCA, and automates remediation from system logs.",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# In-memory incident store (populated by main loop)
_incidents: List[Dict] = []


def add_incident(incident: Dict) -> None:
    _incidents.append(incident)


def get_all_incidents() -> List[Dict]:
    return list(reversed(_incidents))  # newest first


@app.get("/api/incidents", summary="List all detected incidents")
def list_incidents(severity: Optional[str] = None, limit: int = 50):
    incidents = get_all_incidents()
    if severity:
        incidents = [i for i in incidents if i.get("severity", "").lower() == severity.lower()]
    return incidents[:limit]


@app.get("/api/incidents/{incident_id}", summary="Get a specific incident")
def get_incident(incident_id: str):
    for inc in _incidents:
        if inc.get("incident_id") == incident_id:
            return inc
    raise HTTPException(status_code=404, detail=f"Incident {incident_id} not found")


@app.get("/api/stats", summary="Summary statistics")
def stats():
    total = len(_incidents)
    by_severity: Dict[str, int] = {}
    by_service: Dict[str, int] = {}
    for inc in _incidents:
        sev = inc.get("severity", "Unknown")
        svc = inc.get("service", "Unknown")
        by_severity[sev] = by_severity.get(sev, 0) + 1
        by_service[svc] = by_service.get(svc, 0) + 1
    return {
        "total_incidents": total,
        "by_severity": by_severity,
        "by_service": by_service,
    }


@app.get("/api/health", summary="Health check")
def health():
    return {"status": "ok", "incidents_detected": len(_incidents)}


@app.get("/", response_class=HTMLResponse, summary="Web Dashboard")
def dashboard():
    html_path = Path(__file__).parent / "dashboard" / "index.html"
    if html_path.exists():
        return html_path.read_text()
    return "<h1>AI Self-Healing Incident Assistant — dashboard/index.html not found</h1>"
