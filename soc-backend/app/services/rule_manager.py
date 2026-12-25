import glob
import json
import os
import threading
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
import requests
from fastapi import HTTPException
from app.config import RULES_FILE, settings
from app.models.detection import RulesConfigModel, RuleUpdateRequest
from app.services.elasticsearch_service import es_service

HISTORY_DIR = os.path.join(os.path.dirname(RULES_FILE), "history")
MAX_HISTORY_FILES = 30
DETECTION_AUDIT_INDEX = "soc-detection-actions"
ALERT_INDEX = "soc-alerts"

_rules_lock = threading.RLock()
_last_good_config: Optional[Dict[str, Any]] = None
_audit_index_ensured = False

DEFAULT_LOGIC_EXPLANATIONS: Dict[str, str] = {
    "DET-001": "Scans canonical waf.modsecurity events grouped by source.ip; triggers when attack.type == 'sql_injection' count within window_minutes >= threshold.",
    "DET-002": "Scans canonical waf.modsecurity events grouped by source.ip; triggers when repeated attack.type == 'sql_injection' bursts reach >= threshold inside a tight window_minutes (default 5 in 1m).",
    "DET-003": "Groups canonical waf.modsecurity events by source.ip over window_minutes and counts distinct meaningful attack classes (excluding benign, anomaly_threshold, waf_enforced_block); triggers when distinct classes >= distinct_threshold.",
    "DET-004": "Correlates sequenced kill-chain activity per source.ip within window_minutes: requires at least one reconnaissance event (scanner or protocol_violation) timestamped at or before an exploitation event (sql_injection, xss, lfi, rfi, rce, php_injection).",
    "DET-005": "High-priority exploitation detector per source.ip over window_minutes: triggers immediately on >= 1 confirmed rce/php_injection/java_injection event OR when combined high-risk exploit attempts (sqli/xss/lfi/rfi/rce/php/java) reach >= high_volume_threshold. Eligible for automated WAF blocking when severity=critical and confidence >= policy threshold.",
    "DET-006": "Detects potential WAF bypass or Detect-Only exposure per source.ip over window_minutes: triggers when >= threshold waf.modsecurity events have waf.action == 'ALERT' AND backend http.response.status_code in (200, 500).",
}

DEFAULT_FP_NOTES: Dict[str, str] = {
    "DET-001": "Single SQLi hits may occasionally fire on free-text search or CMS fields containing SQL keywords (e.g. 'select', 'union', quotes). Inspect raw ModSecurity section B/H in Event Explorer; if benign, apply a targeted OWASP CRS rule exclusion for that parameter.",
    "DET-002": "Burst SQLi threshold (5/min) strongly filters casual typos, but automated authorized vulnerability scanners (e.g. ZAP/Nuclei) will trigger it. Verify scanner IP and allowlist authorized internal test windows.",
    "DET-003": "Multi-vector correlation (3+ distinct attack categories) has very low false-positive rate in normal user traffic; main false-positive source is internal pentest or DAST tooling.",
    "DET-004": "Normal browsers sending non-standard Host headers followed by an innocent CRS hit can resemble recon + exploit. Confirm whether the reconnaissance event was a real scanner/bad-bot rule (913xxx) vs benign protocol violation (920xxx).",
    "DET-005": "CRITICAL rule eligible for automated WAF blocking (TTL 15m). Verify RCE rule hits (932xxx) against raw request payload before widening exclusions; never allowlist attacker subnets.",
    "DET-006": "Fires whenever ModSecurity logs an ALERT that still returned HTTP 200/500 from the application. Expected if CRS Paranoia Level or anomaly threshold allows low-score matches through; review response impact and tighten CRS threshold if exploit payload succeeded.",
}

RULE_THRESHOLD_META: Dict[str, Dict[str, Any]] = {
    "DET-001": {"threshold_field": "threshold", "threshold_label": "Min SQLi Events", "auto_block_capable": False},
    "DET-002": {"threshold_field": "threshold", "threshold_label": "SQLi Burst Threshold", "auto_block_capable": False},
    "DET-003": {"threshold_field": "distinct_threshold", "threshold_label": "Distinct Attack Classes", "auto_block_capable": False},
    "DET-004": {"threshold_field": "threshold", "threshold_label": "Min Correlated Sequence", "auto_block_capable": False},
    "DET-005": {"threshold_field": "high_volume_threshold", "threshold_label": "High-Volume Burst Threshold", "auto_block_capable": True},
    "DET-006": {"threshold_field": "threshold", "threshold_label": "Min Backend Hit Alerts", "auto_block_capable": False},
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _ensure_detection_audit_index() -> None:
    global _audit_index_ensured
    if _audit_index_ensured:
        return
    try:
        chk = requests.head(
            f"{es_service.base_url}/{DETECTION_AUDIT_INDEX}",
            auth=es_service.auth,
            verify=es_service.verify,
            timeout=5,
        )
        if chk.status_code == 404:
            requests.put(
                f"{es_service.base_url}/{DETECTION_AUDIT_INDEX}",
                auth=es_service.auth,
                verify=es_service.verify,
                json={
                    "settings": {"number_of_shards": 1, "number_of_replicas": 0},
                    "mappings": {
                        "dynamic": "false",
                        "properties": {
                            "@timestamp": {"type": "date"},
                            "action_id": {"type": "keyword"},
                            "rule_id": {"type": "keyword"},
                            "action_type": {"type": "keyword"},
                            "actor": {"type": "keyword"},
                            "previous_version": {"type": "integer"},
                            "new_version": {"type": "integer"},
                            "changes_summary": {"type": "text"},
                            "change_note": {"type": "text"},
                        },
                    },
                },
                timeout=10,
            )
        _audit_index_ensured = True
    except Exception:
        pass


def _record_rule_audit(
    rule_id: str,
    action_type: str,
    actor: str,
    prev_ver: int,
    new_ver: int,
    changes_summary: str,
    change_note: str = "",
) -> None:
    try:
        _ensure_detection_audit_index()
        aid = f"DACT-{uuid.uuid4().hex[:10].upper()}"
        es_service.index_doc(DETECTION_AUDIT_INDEX, {
            "@timestamp": _now_iso(),
            "action_id": aid,
            "rule_id": rule_id,
            "action_type": action_type,
            "actor": actor,
            "previous_version": prev_ver,
            "new_version": new_ver,
            "changes_summary": changes_summary,
            "change_note": change_note,
        }, doc_id=aid)
    except Exception:
        pass


def _enrich_rule_defaults(rule: Dict[str, Any]) -> Dict[str, Any]:
    out = dict(rule)
    rid = out.get("id", "")
    if not (out.get("logic_explanation") or "").strip():
        out["logic_explanation"] = DEFAULT_LOGIC_EXPLANATIONS.get(rid, "")
    if not (out.get("false_positive_notes") or "").strip():
        out["false_positive_notes"] = DEFAULT_FP_NOTES.get(rid, "")
    return out


def _atomic_write_json(path: str, data: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp_path = f"{path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, path)


def _archive_snapshot(cfg: Dict[str, Any], change_note: str = "") -> str:
    os.makedirs(HISTORY_DIR, exist_ok=True)
    ver = int(cfg.get("version", 1))
    ts_slug = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    fname = f"rules_v{ver:04d}_{ts_slug}.json"
    fpath = os.path.join(HISTORY_DIR, fname)
    snapshot = dict(cfg)
    snapshot["archived_at"] = _now_iso()
    if change_note:
        snapshot["change_note"] = change_note
    _atomic_write_json(fpath, snapshot)

    files = sorted(glob.glob(os.path.join(HISTORY_DIR, "rules_v*.json")))
    if len(files) > MAX_HISTORY_FILES:
        for old_f in files[: len(files) - MAX_HISTORY_FILES]:
            try:
                os.remove(old_f)
            except OSError:
                pass
    return fname


def get_active_rules_config() -> Dict[str, Any]:
    """Safely load & validate rules.json with last-known-good fallback and logic/FP enrichment."""
    global _last_good_config
    with _rules_lock:
        try:
            with open(RULES_FILE, "r", encoding="utf-8") as f:
                raw = json.load(f)
            validated = RulesConfigModel.model_validate(raw).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated.get("rules", [])]
            _last_good_config = validated
            return validated
        except Exception:
            if _last_good_config is not None:
                return json.loads(json.dumps(_last_good_config))
            raise


def get_rule_telemetry() -> Dict[str, Dict[str, Any]]:
    """Live alert hit counts & last trigger time per detection rule from soc-alerts."""
    stats: Dict[str, Dict[str, Any]] = {}
    try:
        policy = settings.get_policy()
        auto_blk_enabled = bool(policy.get("auto_block_enabled", False))
        min_sev = str(policy.get("auto_block_min_severity", "critical")).lower()
        min_conf = int(policy.get("confidence_threshold", 80))
    except Exception:
        auto_blk_enabled, min_sev, min_conf = True, "critical", 80

    try:
        res = es_service.search(ALERT_INDEX, {
            "size": 0,
            "aggs": {
                "by_rule": {
                    "terms": {"field": "rule_id", "size": 20},
                    "aggs": {
                        "last_triggered": {"max": {"field": "@timestamp"}},
                        "active_alerts": {
                            "filter": {"terms": {"status": ["OPEN", "ACKNOWLEDGED", "INVESTIGATING"]}}
                        },
                    },
                }
            },
        })
        for b in res.get("aggregations", {}).get("by_rule", {}).get("buckets", []):
            rid = b["key"]
            stats[rid] = {
                "total_alerts": b["doc_count"],
                "active_alerts": b.get("active_alerts", {}).get("doc_count", 0),
                "last_triggered_at": b.get("last_triggered", {}).get("value_as_string"),
            }
    except Exception:
        pass

    cfg = get_active_rules_config()
    enriched: Dict[str, Dict[str, Any]] = {}
    for r in cfg.get("rules", []):
        rid = r["id"]
        meta = RULE_THRESHOLD_META.get(rid, {"threshold_field": "threshold", "threshold_label": "Threshold", "auto_block_capable": False})
        s = stats.get(rid, {"total_alerts": 0, "active_alerts": 0, "last_triggered_at": None})
        auto_eligible = bool(
            auto_blk_enabled
            and r.get("enabled", True)
            and str(r.get("severity", "")).lower() == min_sev
            and int(r.get("confidence", 0)) >= min_conf
        )
        enriched[rid] = {
            **s,
            "threshold_field": meta["threshold_field"],
            "threshold_label": meta["threshold_label"],
            "auto_block_eligible": auto_eligible,
        }
    return enriched


def update_rule(rule_id: str, patch_req: RuleUpdateRequest, actor: str) -> Dict[str, Any]:
    global _last_good_config
    with _rules_lock:
        current = get_active_rules_config()
        rules = current.get("rules", [])
        target_idx = next((i for i, r in enumerate(rules) if r["id"] == rule_id), None)
        if target_idx is None:
            raise HTTPException(status_code=404, detail=f"Detection rule {rule_id} not found")

        patch_data = patch_req.model_dump(exclude_none=True)
        change_note = patch_data.pop("change_note", "") or f"Updated {rule_id} by {actor}"
        if not patch_data:
            raise HTTPException(status_code=400, detail="No valid rule fields provided to update")

        old_rule = current["rules"][target_idx]
        diff_parts = []
        for k, v in patch_data.items():
            if old_rule.get(k) != v:
                diff_parts.append(f"{k}: {old_rule.get(k)} -> {v}")
        changes_summary = "; ".join(diff_parts) if diff_parts else "Rule metadata saved"

        action_type = "RULE_UPDATED"
        if list(patch_data.keys()) == ["enabled"]:
            action_type = "RULE_ENABLED" if patch_data["enabled"] else "RULE_DISABLED"

        updated_cfg = json.loads(json.dumps(current))
        updated_cfg["rules"][target_idx].update(patch_data)
        prev_ver = int(current.get("version", 1))
        updated_cfg["version"] = prev_ver + 1
        updated_cfg["updated_at"] = _now_iso()
        updated_cfg["updated_by"] = actor

        try:
            validated = RulesConfigModel.model_validate(updated_cfg).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated["rules"]]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid rule configuration: {exc}") from exc

        archived_file = _archive_snapshot(current, change_note=f"Pre-update snapshot before v{validated['version']}: {change_note}")
        _atomic_write_json(RULES_FILE, validated)
        _last_good_config = validated
        _record_rule_audit(rule_id, action_type, actor, prev_ver, validated["version"], changes_summary, change_note)
        return {
            "config": validated,
            "updated_rule": validated["rules"][target_idx],
            "previous_version_archived": archived_file,
        }


def list_rule_history(limit: int = 30) -> List[Dict[str, Any]]:
    with _rules_lock:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        files = sorted(glob.glob(os.path.join(HISTORY_DIR, "rules_v*.json")), reverse=True)[:limit]
        items: List[Dict[str, Any]] = []
        for fpath in files:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    snap = json.load(f)
                rules = snap.get("rules", [])
                items.append({
                    "version": snap.get("version"),
                    "filename": os.path.basename(fpath),
                    "updated_at": snap.get("updated_at"),
                    "archived_at": snap.get("archived_at"),
                    "updated_by": snap.get("updated_by"),
                    "change_note": snap.get("change_note", ""),
                    "rules_total": len(rules),
                    "rules_enabled": sum(1 for r in rules if r.get("enabled", True)),
                })
            except Exception:
                continue
        return items


def list_rule_audit(rule_id: Optional[str] = None, limit: int = 50) -> List[Dict[str, Any]]:
    _ensure_detection_audit_index()
    try:
        q: Dict[str, Any] = {
            "size": limit,
            "sort": [{"@timestamp": "desc"}],
            "query": {"term": {"rule_id": rule_id.upper()}} if rule_id else {"match_all": {}},
        }
        res = es_service.search(DETECTION_AUDIT_INDEX, q)
        return [h["_source"] for h in res.get("hits", {}).get("hits", [])]
    except Exception:
        return []


def rollback_rules(target_version: int, actor: str) -> Dict[str, Any]:
    global _last_good_config
    with _rules_lock:
        os.makedirs(HISTORY_DIR, exist_ok=True)
        matches = sorted(glob.glob(os.path.join(HISTORY_DIR, f"rules_v{target_version:04d}_*.json")), reverse=True)
        if not matches:
            raise HTTPException(status_code=404, detail=f"Archived rules version {target_version} not found")

        with open(matches[0], "r", encoding="utf-8") as f:
            snap_raw = json.load(f)

        current = get_active_rules_config()
        prev_ver = int(current.get("version", 1))
        restored_candidate = {
            "version": prev_ver + 1,
            "updated_at": _now_iso(),
            "updated_by": actor,
            "scan_interval_seconds": snap_raw.get("scan_interval_seconds", 10),
            "rules": snap_raw.get("rules", []),
        }
        try:
            validated = RulesConfigModel.model_validate(restored_candidate).model_dump()
            validated["rules"] = [_enrich_rule_defaults(r) for r in validated["rules"]]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Archived version {target_version} failed validation: {exc}") from exc

        archived_current = _archive_snapshot(current, change_note=f"Pre-rollback snapshot before restoring v{target_version}")
        _atomic_write_json(RULES_FILE, validated)
        _last_good_config = validated
        _record_rule_audit(
            "ALL",
            "RULE_ROLLED_BACK",
            actor,
            prev_ver,
            validated["version"],
            f"Restored rules snapshot from v{target_version} into v{validated['version']}",
            f"Rollback from v{prev_ver} to v{target_version}",
        )
        return {
            "config": validated,
            "rolled_back_from_version": prev_ver,
            "restored_rules_from_version": target_version,
            "previous_version_archived": archived_current,
        }
