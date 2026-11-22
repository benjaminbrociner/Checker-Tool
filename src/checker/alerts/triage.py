"""Turn scanned-alert results into an overall verdict and next steps."""

from __future__ import annotations

from checker.models import Verdict

# Worst first: the order a consolidated alert verdict is chosen in.
SEVERITY = (Verdict.MALICIOUS, Verdict.SUSPICIOUS, Verdict.UNKNOWN, Verdict.CLEAN)

RECOMMENDED: dict[Verdict, list[str]] = {
    Verdict.MALICIOUS: [
        "Block the malicious indicators at the firewall / proxy / EDR.",
        "Isolate affected host(s) and reset the named user's sessions.",
        "Escalate per the IR runbook; preserve the alert and artifacts.",
    ],
    Verdict.SUSPICIOUS: [
        "Corroborate with other telemetry before acting.",
        "Watch the host/user; consider a temporary block.",
        "Keep the case open pending confirmation.",
    ],
    Verdict.UNKNOWN: [
        "Not enough signal — gather context (detonate the file, review logs).",
        "Do not close as benign without corroboration.",
    ],
    Verdict.CLEAN: [
        "No action on these indicators; close if the rest of the alert agrees.",
    ],
}


def overall_verdict(verdicts: list[Verdict]) -> Verdict:
    for level in SEVERITY:
        if level in verdicts:
            return level
    return Verdict.UNKNOWN


def recommended_actions(verdict: Verdict) -> list[str]:
    return RECOMMENDED.get(verdict, RECOMMENDED[Verdict.UNKNOWN])
