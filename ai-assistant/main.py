"""
AI Self-Healing Incident Assistant — Main Orchestrator

Flow every POLL_INTERVAL seconds:
  1. LogPoller   → fetch new /logs entries (deduplicated)
  2. IncidentDetector → group into incidents, filter noise
  3. RCAGenerator → Claude API generates RCA + confidence scores
  4. ActionExecutor → automated remediation + ticket + alert
  5. Store in memory + print formatted report matching example output
  6. API server serves incidents + dashboard on port 8081
"""

import os
import signal
import sys
import threading
import time
from datetime import datetime
from typing import Dict, List

import uvicorn
from dotenv import load_dotenv

import api_server
from action_executor import ActionExecutor
from incident_detector import IncidentDetector
from log_poller import LogPoller
from rca_generator import RCAGenerator

load_dotenv()

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8080")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "")
GITHUB_REPO = os.getenv("GITHUB_REPO", "")
POLL_INTERVAL = int(os.getenv("POLL_INTERVAL", "30"))
API_PORT = int(os.getenv("API_PORT", "8081"))

_running = True


def _fmt_timestamp(iso: str) -> str:
    """Convert ISO-8601 to human-readable format like the example output."""
    try:
        dt = datetime.fromisoformat(iso.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M:%S IST")
    except Exception:
        return iso


def _log_snippet(logs: List[Dict]) -> str:
    lines = []
    for log in logs[:4]:
        level = log.get("level", "INFO")
        msg = log.get("message", "")
        error = log.get("error_type", "")
        if error:
            lines.append(f"{level}: [{error}] {msg}")
        else:
            lines.append(f"{level}: {msg}")
    return "\n".join(lines)


def _format_actions(actions: List[Dict]) -> str:
    lines = []
    for i, action in enumerate(actions, 1):
        lines.append(f"{i}. {action['type']}")
        lines.append(f"   i. {action['detail']}")
        if action.get("url"):
            lines.append(f"      URL: {action['url']}")
    return "\n".join(lines)


def _split_rca_sections(rca_text: str):
    """
    Split rca_text into two parts so that Automated Actions can be inserted
    between Impact and Recommended Fix — matching the example output order:
    RCA → causes → Impact → Automated Actions → Recommended Fix → Confidence Score
    """
    import re
    # Find "Recommended Fix" section (case-insensitive)
    match = re.search(r"\nRecommended Fix", rca_text, re.IGNORECASE)
    if match:
        before = rca_text[: match.start()].rstrip()
        after = rca_text[match.start():].lstrip()
        return before, after
    # Fallback: no split
    return rca_text, ""


def _print_incident_report(incident: Dict, actions: List[Dict]) -> None:
    """Print the incident report in the exact format from the problem statement example."""
    sep = "=" * 65

    snippet = _log_snippet(incident.get("logs", []))
    rca_text = incident.get("rca_text", "RCA generation skipped (no API key configured).")
    actions_text = _format_actions(actions)

    # Split so actions appear between Impact and Recommended Fix
    rca_before_fix, rca_fix_and_conf = _split_rca_sections(rca_text)

    report = f"""
{sep}
  Incident Detected
Incident ID: {incident['incident_id']}
Timestamp: {_fmt_timestamp(incident['timestamp'])}
Source Service: {incident['service']}
Severity: {incident['severity']}

Log Snippet:
{snippet}

{rca_before_fix}

Automated Actions Triggered
{actions_text}

{rca_fix_and_conf}
{sep}
"""
    print(report)


def _start_api_server():
    uvicorn.run(
        api_server.app,
        host="0.0.0.0",
        port=API_PORT,
        log_level="warning",
    )


def _signal_handler(sig, frame):
    global _running
    print("\n[Main] Shutting down gracefully...")
    _running = False
    sys.exit(0)


def main():
    global _running
    signal.signal(signal.SIGINT, _signal_handler)
    signal.signal(signal.SIGTERM, _signal_handler)

    print(f"""
╔══════════════════════════════════════════════════════════╗
║        AI Self-Healing Incident Assistant v1.0           ║
║        Wissen Technology Hackathon 2026                  ║
╚══════════════════════════════════════════════════════════╝
  Backend URL  : {BACKEND_URL}
  Poll Interval: {POLL_INTERVAL}s
  Dashboard    : http://localhost:{API_PORT}
  Claude AI    : {'✓ Configured' if ANTHROPIC_API_KEY else '✗ Missing ANTHROPIC_API_KEY'}
  GitHub Issues: {'✓ Configured' if (GITHUB_TOKEN and GITHUB_REPO) else '✗ Not configured (simulated tickets)'}
""")

    # Start API server in background thread
    server_thread = threading.Thread(target=_start_api_server, daemon=True)
    server_thread.start()
    print(f"[Main] Dashboard running at http://localhost:{API_PORT}\n")

    # Initialise components
    poller = LogPoller(BACKEND_URL)
    detector = IncidentDetector()
    rca_gen = RCAGenerator(ANTHROPIC_API_KEY) if ANTHROPIC_API_KEY else None
    executor = ActionExecutor(
        github_token=GITHUB_TOKEN or None,
        github_repo=GITHUB_REPO or None,
    )

    if not rca_gen:
        print("[Main] WARNING: ANTHROPIC_API_KEY not set — RCA will use fallback templates.\n")

    print(f"[Main] Starting log polling every {POLL_INTERVAL}s...\n")

    while _running:
        try:
            new_logs = poller.poll()

            if new_logs:
                print(f"[Main] Ingested {len(new_logs)} new log entries")

                incidents = detector.detect(new_logs)

                if incidents:
                    print(f"[Main] Detected {len(incidents)} new incident(s)")

                for incident in incidents:
                    # Task 3: Generate RCA
                    if rca_gen:
                        print(f"[Main] Generating RCA for {incident['incident_id']} ({incident['primary_error']})...")
                        incident = rca_gen.generate(incident)
                    else:
                        from rca_generator import RCAGenerator as RG
                        incident["rca_text"] = RG.__new__(RG)._fallback_rca(incident)
                        incident["rca_confidence"] = 82
                        incident["detection_confidence"] = 88

                    # Task 4: Execute automated actions
                    actions = executor.execute(incident)
                    incident["actions"] = actions

                    # Store in API server
                    api_server.add_incident(incident)

                    # Print formatted report
                    _print_incident_report(incident, actions)

            else:
                print(f"[Main] No new logs — next poll in {POLL_INTERVAL}s")

        except Exception as e:
            print(f"[Main] Unexpected error: {e}")

        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    main()
