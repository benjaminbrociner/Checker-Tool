"""VirusTotal API v3 (lookup only).

Endpoints (GET, header `x-apikey`):
  /files/{hash}, /urls/{url_id}, /domains/{domain}, /ip_addresses/{ip}
url_id = unpadded URL-safe base64 of the URL.

We never POST /urls or /files: submitting shares the indicator with VT's
community and subscribers. Public API: 4 requests/min, 500/day, and its
terms forbid use in commercial products/workflows.
"""

from __future__ import annotations

import base64
from datetime import UTC, datetime
from typing import Any, ClassVar

from checker.checkers.base import Checker, saturating
from checker.models import CheckResult, CheckStatus, FactValue, Indicator, IndicatorType, Signal

BASE_URL = "https://www.virustotal.com/api/v3"


def url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def _path_for(indicator: Indicator) -> str:
    match indicator.type:
        case IndicatorType.URL:
            return f"/urls/{url_id(indicator.value)}"
        case IndicatorType.DOMAIN:
            return f"/domains/{indicator.value}"
        case IndicatorType.IP:
            return f"/ip_addresses/{indicator.value}"
        case IndicatorType.HASH:
            return f"/files/{indicator.value}"
    raise ValueError(f"unsupported type {indicator.type}")


def _iso_from_epoch(value: Any) -> str | None:
    if isinstance(value, int | float) and value > 0:
        return datetime.fromtimestamp(value, UTC).date().isoformat()
    return None


class VirusTotalChecker(Checker):
    name = "virustotal"
    display_name = "VirusTotal"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset(
        {IndicatorType.URL, IndicatorType.DOMAIN, IndicatorType.IP, IndicatorType.HASH}
    )
    egress_hosts: ClassVar[frozenset[str]] = frozenset({"www.virustotal.com"})
    key_setting = "vt_api_key"
    key_env = "VT_API_KEY"
    order = 10

    async def check(self, indicator: Indicator) -> CheckResult:
        key = self.api_key() or ""
        resp = await self.fetch("GET", BASE_URL + _path_for(indicator), headers={"x-apikey": key})
        if resp.status_code == 404:
            return self.result(
                CheckStatus.NOT_FOUND,
                "VirusTotal has no record of this indicator (lookup only; nothing was submitted).",
            )
        failure = self.http_failure(resp)
        if failure is not None:
            return failure
        attrs = _attributes(resp.payload)
        if attrs is None:
            return self.result(CheckStatus.ERROR, "VirusTotal returned an unexpected response.")
        result = self._evaluate(indicator, attrs)
        if self._want_behaviour(indicator, result):
            guard = self.ctx.rate_guard
            # The behaviour report is a second VT call: it counts against the same quota.
            if guard is None or guard.try_acquire():
                result = await self._with_behaviour(indicator, result, key)
            else:
                result = result.model_copy(
                    update={
                        "message": result.message
                        + " Sandbox behaviour skipped (VirusTotal rate limit reached)."
                    }
                )
        return result

    def _want_behaviour(self, indicator: Indicator, result: CheckResult) -> bool:
        return (
            indicator.type is IndicatorType.HASH
            and self.ctx.settings.vt_behaviour
            and any("detections" in sig.id for sig in result.signals)
        )

    async def _with_behaviour(
        self, indicator: Indicator, result: CheckResult, key: str
    ) -> CheckResult:
        """Merge VT's sandbox behaviour report (what the file did when detonated) into
        the result. Passive: reads an existing report, never submits for detonation."""
        try:
            resp = await self.fetch(
                "GET",
                f"{BASE_URL}/files/{indicator.value}/behaviour_summary",
                headers={"x-apikey": key},
            )
        except Exception:  # behaviour is a bonus; never fail the main lookup over it
            return result
        # behaviour_summary returns the summary directly under "data" (no "attributes").
        data = resp.payload.get("data") if isinstance(resp.payload, dict) else None
        if resp.status_code != 200 or not isinstance(data, dict):
            return result
        signals, facts = _behaviour(data, self.signal)
        if not facts:
            return result
        return self.result(
            result.status,
            result.message + " Sandbox behaviour included.",
            signals=[*result.signals, *signals],
            facts={**result.facts, **facts},
            vouches=result.vouches,
        )

    def _evaluate(self, indicator: Indicator, attrs: dict[str, Any]) -> CheckResult:
        stats = attrs.get("last_analysis_stats") or {}
        malicious = _int(stats.get("malicious"))
        suspicious = _int(stats.get("suspicious"))
        engines = sum(
            _int(stats.get(k)) for k in ("malicious", "suspicious", "harmless", "undetected")
        )
        reputation = attrs.get("reputation")
        labels = _engine_labels(attrs, int(self.params.get("max_labels", 5)))

        signals: list[Signal] = []
        if malicious > 0:
            signals.append(
                self.signal(
                    "vt.malicious_detections",
                    f"{malicious}/{engines} engines flag it as malicious",
                    saturating(malicious, float(self.params.get("malicious_saturation", 10))),
                    {"malicious": malicious, "engines": engines, "labels": labels},
                )
            )
        if suspicious > 0:
            signals.append(
                self.signal(
                    "vt.suspicious_detections",
                    f"{suspicious}/{engines} engines flag it as suspicious",
                    saturating(suspicious, float(self.params.get("suspicious_saturation", 5))),
                    {"suspicious": suspicious, "engines": engines},
                )
            )
        if isinstance(reputation, int) and reputation < 0:
            signals.append(
                self.signal(
                    "vt.negative_reputation",
                    f"community reputation {reputation}",
                    saturating(-reputation, float(self.params.get("reputation_saturation", 50))),
                    {"reputation": reputation},
                )
            )

        facts: dict[str, FactValue] = {
            "detections": f"{malicious} malicious / {suspicious} suspicious of {engines} engines",
            "reputation": reputation if isinstance(reputation, int) else None,
            "last_analysis": _iso_from_epoch(attrs.get("last_analysis_date")),
        }
        facts.update(_type_facts(indicator.type, attrs))
        min_engines = int(self.params.get("min_engines_to_vouch", 10))
        message = "Analysis found." if engines else "Known to VirusTotal but never analysed."
        return self.result(
            CheckStatus.OK,
            message,
            signals=signals,
            facts={k: v for k, v in facts.items() if v not in (None, "")},
            vouches=engines >= min_engines,
        )


def _attributes(payload: Any) -> dict[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    data = payload.get("data")
    if not isinstance(data, dict):
        return None
    attrs = data.get("attributes")
    return attrs if isinstance(attrs, dict) else None


def _int(value: Any) -> int:
    return value if isinstance(value, int) and value > 0 else 0


def _engine_labels(attrs: dict[str, Any], limit: int) -> list[str]:
    results = attrs.get("last_analysis_results")
    if not isinstance(results, dict):
        return []
    labels: list[str] = []
    for engine, info in results.items():
        if isinstance(info, dict) and info.get("category") == "malicious":
            labels.append(f"{engine}: {info.get('result') or 'malicious'}")
        if len(labels) >= limit:
            break
    return labels


def _type_facts(kind: IndicatorType, attrs: dict[str, Any]) -> dict[str, FactValue]:
    facts: dict[str, FactValue] = {}
    if kind is IndicatorType.HASH:
        ptc = attrs.get("popular_threat_classification")
        if isinstance(ptc, dict):
            facts["threat_label"] = ptc.get("suggested_threat_label")
        facts["file_type"] = attrs.get("type_description")
        facts["name"] = attrs.get("meaningful_name")
        facts["first_seen"] = _iso_from_epoch(attrs.get("first_submission_date"))
    elif kind is IndicatorType.IP:
        facts["as_owner"] = attrs.get("as_owner")
        facts["asn"] = attrs.get("asn")
        facts["country"] = attrs.get("country")
    elif kind is IndicatorType.DOMAIN:
        cats = attrs.get("categories")
        if isinstance(cats, dict):
            unique = sorted({str(v) for v in cats.values()})[:4]
            facts["categories"] = ", ".join(unique) or None
        facts["created"] = _iso_from_epoch(attrs.get("creation_date"))
    elif kind is IndicatorType.URL:
        facts["final_url"] = attrs.get("last_final_url")
        facts["title"] = attrs.get("title")
    return {k: v for k, v in facts.items() if isinstance(v, str | int | float | bool)}


def _str_items(value: Any, limit: int = 8) -> list[str]:
    if not isinstance(value, list):
        return []
    out: list[str] = []
    for item in value:
        if isinstance(item, str) and item.strip():
            out.append(item.strip()[:200])
        if len(out) >= limit:
            break
    return out


def _mitre_ids(data: dict[str, Any], limit: int = 25) -> list[str]:
    ids: list[str] = []
    raw = data.get("mitre_attack_techniques") or data.get("attack_techniques")
    if isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict) and item.get("id"):
                ids.append(str(item["id"])[:20])
            elif isinstance(item, str):
                ids.append(item[:20])
    elif isinstance(raw, dict):
        ids = [str(k)[:20] for k in raw]
    seen: dict[str, None] = {}
    for i in ids:
        seen.setdefault(i, None)
    return list(seen)[:limit]


def _behaviour(data: dict[str, Any], signal: Any) -> tuple[list[Signal], dict[str, FactValue]]:
    """Parse VT's aggregated sandbox behaviour into (signals, facts)."""
    processes = _str_items(data.get("processes_created") or data.get("command_executions"))
    files_written = _str_items(data.get("files_written"))
    registry = data.get("registry_keys_set")
    reg_count = len(registry) if isinstance(registry, list) else 0
    mutexes = _str_items(data.get("mutexes_created") or data.get("mutexes_opened"))

    hosts: list[str] = []
    for item in data.get("dns_lookups") or []:
        if isinstance(item, dict) and item.get("hostname"):
            hosts.append(str(item["hostname"])[:200])
    for item in data.get("ip_traffic") or []:
        if isinstance(item, dict) and item.get("destination_ip"):
            hosts.append(str(item["destination_ip"])[:60])
    http_urls: list[str] = []
    for item in data.get("http_conversations") or []:
        if isinstance(item, dict) and item.get("url"):
            http_urls.append(str(item["url"])[:300])
    contacted = list(dict.fromkeys(hosts))
    techniques = _mitre_ids(data)

    facts: dict[str, FactValue] = {}
    if processes:
        facts["sandbox_processes"] = ", ".join(processes[:6])
    if files_written:
        facts["sandbox_files_written"] = ", ".join(files_written[:6])
    if reg_count:
        facts["sandbox_registry_changes"] = reg_count
    if mutexes:
        facts["sandbox_mutexes"] = ", ".join(mutexes[:6])
    if contacted:
        facts["sandbox_contacted_hosts"] = ", ".join(contacted[:20])
    if http_urls:
        facts["sandbox_http"] = ", ".join(http_urls[:6])
    if techniques:
        facts["sandbox_mitre"] = ", ".join(techniques)

    signals: list[Signal] = []
    if contacted:
        signals.append(
            signal(
                "vt.sandbox_network_contact",
                f"when detonated (VT sandbox) it contacted {len(contacted)} host(s)",
                evidence={"hosts": contacted[:20], "mitre": techniques[:10]},
            )
        )
    return signals, facts
