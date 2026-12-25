import os
import paramiko
import json
import uuid
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')
ES_USER = os.getenv('ES_USER', 'elastic')
ES_PASS = require_env('ES_PASS')

siem = paramiko.SSHClient()
siem.set_missing_host_key_policy(paramiko.AutoAddPolicy())
siem.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

WAF_DV = "06dfb058-0874-4169-a2cd-c351bed3e6e0"
ALR_DV = "dv-soc-alerts"
INC_DV = "dv-soc-incidents"
ACT_DV = "dv-soc-incident-actions"
RSP_DV = "dv-soc-response-events"

def make_metric_vis(vis_id, title, dv_id, label, agg_type="count", field=None, query="", color="#00A69B"):
    agg = {"id": "1", "enabled": True, "type": agg_type, "schema": "metric", "params": {"customLabel": label}}
    if field:
        agg["params"]["field"] = field
    vis_state = {
        "title": title, "type": "metric",
        "params": {
            "addTooltip": True, "addLegend": False, "type": "metric",
            "metric": {"percentageMode": False, "useRanges": False, "colorSchema": "Green to Red", "metricColorMode": "None", "colorsRange": [{"from": 0, "to": 100000}], "labels": {"show": True}, "style": {"bgFill": "#000", "bgColor": False, "labelColor": False, "subText": "", "fontSize": 48}},
        },
        "aggs": [agg],
    }
    return {
        "id": vis_id, "type": "visualization",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
        "attributes": {
            "title": title, "description": title, "version": 1,
            "uiStateJSON": json.dumps({"vis": {"defaultColors": {label: color}}}),
            "visState": json.dumps(vis_state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
        },
        "references": [{"id": dv_id, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
    }

def make_pie_vis(vis_id, title, dv_id, field, query="", colors=None):
    vis_state = {
        "title": title, "type": "pie",
        "params": {"type": "pie", "addTooltip": True, "addLegend": True, "legendPosition": "right", "isDonut": True, "labels": {"show": True, "values": True, "truncate": 100}},
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {}},
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": field, "size": 15, "order": "desc", "orderBy": "1", "otherBucket": False}},
        ],
    }
    return {
        "id": vis_id, "type": "visualization",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
        "attributes": {
            "title": title, "description": title, "version": 1,
            "uiStateJSON": json.dumps({"vis": {"colors": colors}}) if colors else "{}",
            "visState": json.dumps(vis_state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
        },
        "references": [{"id": dv_id, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
    }

def make_hbar_vis(vis_id, title, dv_id, field, query="", color="#D32F2F"):
    vis_state = {
        "title": title, "type": "horizontal_bar",
        "params": {
            "type": "histogram", "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "left", "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 200}, "title": {}, "style": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "bottom", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 100}, "title": {"text": "Count"}, "style": {}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "normal", "data": {"label": "Count", "id": "1"}, "valueAxis": "ValueAxis-1"}],
            "addTooltip": True, "detailedTooltip": True, "palette": {"type": "palette", "name": "default"}, "addLegend": False,
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Count"}},
            {"id": "2", "enabled": True, "type": "terms", "schema": "segment", "params": {"field": field, "size": 10, "order": "desc", "orderBy": "1"}},
        ],
    }
    return {
        "id": vis_id, "type": "visualization",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
        "attributes": {
            "title": title, "description": title, "version": 1,
            "uiStateJSON": json.dumps({"vis": {"defaultColors": {"Count": color}}}),
            "visState": json.dumps(vis_state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
        },
        "references": [{"id": dv_id, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
    }

def make_timeline_vis(vis_id, title, dv_id, split_field, ts_field="@timestamp", query="", colors=None):
    vis_state = {
        "title": title, "type": "histogram",
        "params": {
            "type": "histogram", "grid": {"categoryLines": False},
            "categoryAxes": [{"id": "CategoryAxis-1", "type": "category", "position": "bottom", "show": True, "scale": {"type": "linear"}, "labels": {"show": True, "filter": True, "truncate": 100}, "title": {}, "style": {}}],
            "valueAxes": [{"id": "ValueAxis-1", "name": "LeftAxis-1", "type": "value", "position": "left", "show": True, "scale": {"type": "linear", "mode": "normal"}, "labels": {"show": True, "rotate": 0, "filter": True, "truncate": 100}, "title": {"text": "Events"}, "style": {}}],
            "seriesParams": [{"show": True, "type": "histogram", "mode": "stacked", "data": {"label": "Events", "id": "1"}, "valueAxis": "ValueAxis-1"}],
            "addTooltip": True, "detailedTooltip": True, "palette": {"type": "palette", "name": "default"}, "addLegend": True, "legendPosition": "right",
        },
        "aggs": [
            {"id": "1", "enabled": True, "type": "count", "schema": "metric", "params": {"customLabel": "Events"}},
            {"id": "2", "enabled": True, "type": "date_histogram", "schema": "segment", "params": {"field": ts_field, "interval": "auto", "min_doc_count": 1}},
            {"id": "3", "enabled": True, "type": "terms", "schema": "group", "params": {"field": split_field, "size": 6, "order": "asc", "orderBy": "_key"}},
        ],
    }
    return {
        "id": vis_id, "type": "visualization",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
        "attributes": {
            "title": title, "description": title, "version": 1,
            "uiStateJSON": json.dumps({"vis": {"colors": colors or {}}}),
            "visState": json.dumps(vis_state),
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
        },
        "references": [{"id": dv_id, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
    }

def make_search_obj(search_id, title, dv_id, columns, sort_field="@timestamp", query=""):
    tab_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, search_id))
    return {
        "id": search_id, "type": "search",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "10.13.0",
        "attributes": {
            "title": title, "description": title,
            "tabs": [{
                "id": tab_id, "label": title,
                "attributes": {
                    "columns": columns,
                    "sort": [[sort_field, "desc"]],
                    "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": query, "language": "kuery"}, "filter": [], "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index"})},
                },
            }],
        },
        "references": [{"id": dv_id, "name": "kibanaSavedObjectMeta.searchSourceJSON.index", "type": "index-pattern"}],
    }, tab_id

def make_dash_obj(dash_id, title, panels):
    panel_list = []
    refs = []
    for idx, p in enumerate(panels):
        pid = f"p_{idx}"
        if p["kind"] == "vis":
            panel_list.append({"type": "legacy_vis", "embeddableConfig": {}, "panelIndex": pid, "gridData": {**p["grid"], "i": pid}})
            refs.append({"id": p["ref_id"], "name": f"{pid}:savedObjectRef", "type": "visualization"})
        elif p["kind"] == "search":
            panel_list.append({"type": "discover_session", "embeddableConfig": {"selectedTabId": p["tab_id"]}, "panelIndex": pid, "gridData": {**p["grid"], "i": pid}})
            refs.append({"id": p["ref_id"], "name": f"{pid}:savedObjectRef", "type": "search"})
    return {
        "id": dash_id, "type": "dashboard",
        "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "10.3.0",
        "attributes": {
            "title": title, "description": "ORBIT SIEM — WAF SOC Operations Center",
            "panelsJSON": json.dumps(panel_list),
            "optionsJSON": json.dumps({"autoApplyFilters": True, "hidePanelBorders": False, "hidePanelTitles": False, "syncColors": True, "syncCursor": True, "syncTooltips": True, "useMargins": True}),
            "refreshInterval": {"pause": False, "value": 10000},
            "timeFrom": "now-24h", "timeRestore": True, "timeTo": "now",
            "kibanaSavedObjectMeta": {"searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}})},
        },
        "references": refs,
    }

# Canonical 1-request-1-event deduplication queries across the 3 WAF log streams
CANONICAL_Q = 'event.dataset: "waf.modsecurity" or (event.dataset: "waf.nginx_access" and waf.action: "ALLOW") or (event.dataset: "waf.nginx_error" and waf.rule_id: "SOC_BLOCKLIST")'
CANONICAL_ATTACK_Q = '(event.dataset: "waf.modsecurity" and waf.action: ("BLOCK" or "ALERT")) or (event.dataset: "waf.nginx_error" and waf.rule_id: "SOC_BLOCKLIST")'
ATTACK_CLASS_Q = f'({CANONICAL_ATTACK_Q}) and not attack.type: ("anomaly_threshold" or "waf_enforced_block" or "benign")'

objects = []

# Dashboard 1: SOC Overview (Clean Funnel KPIs + Separated Attack Classification & Security Action)
s_ov_alr, t_ov_alr = make_search_obj(
    "soc-ov-crit-alr", "Recent Critical & High Alerts", ALR_DV,
    ["alert_id", "rule_id", "rule_name", "severity", "source_ip", "incident_id", "event_count"],
    query='severity: ("critical" or "high")'
)
objects += [
    make_metric_vis("soc-ov-m1", "Security • Normalized Events", WAF_DV, "Normalized Events", query=CANONICAL_Q, color="#38bdf8"),
    make_metric_vis("soc-ov-m-blk", "Security • Blocked & Alerted", WAF_DV, "Blocked / Alerted", query=CANONICAL_ATTACK_Q, color="#F57C00"),
    make_metric_vis("soc-ov-m2", "Security • Correlated Alerts", ALR_DV, "SOC Alerts", color="#FFA600"),
    make_metric_vis("soc-ov-m3", "Operations • Critical & High", INC_DV, "Critical / High", query='severity: ("critical" or "high")', color="#E62727"),
    make_metric_vis("soc-ov-m5", "Operations • Open Incidents", INC_DV, "Open Incidents", query='status: ("NEW" or "INVESTIGATING" or "CONTAINED")', color="#A05195"),
    make_metric_vis("soc-ov-m6", "Operations • Verified Blocks", RSP_DV, "Blocked IPs", agg_type="cardinality", field="source_ip", query='action: "block" and status: "VERIFIED"', color="#D32F2F"),
    make_timeline_vis("soc-ov-trend", "Traffic & Security Action Trends", WAF_DV, "waf.action", query=CANONICAL_Q, colors={"BLOCK": "#E62727", "ALERT": "#FFA600", "ALLOW": "#00A69B"}),
    make_pie_vis("soc-ov-atk-dist", "Attack Classification (OWASP CRS)", WAF_DV, "waf.attack_type", query=ATTACK_CLASS_Q),
    make_hbar_vis("soc-ov-top-ip", "Top Attack Source IPs", WAF_DV, "source.ip", query=CANONICAL_ATTACK_Q),
    make_hbar_vis("soc-ov-top-tgt", "Top Target Websites", WAF_DV, "destination.domain", query=CANONICAL_Q, color="#2F4B7C"),
    make_pie_vis("soc-ov-action-dist", "Security Action Distribution", WAF_DV, "waf.action", query=CANONICAL_Q, colors={"BLOCK": "#E62727", "ALERT": "#FFA600", "ALLOW": "#00A69B"}),
    s_ov_alr,
    make_dash_obj("soc-dashboard-1-overview", "1. SOC Overview", [
        {"kind": "vis", "ref_id": "soc-ov-m1", "grid": {"x": 0, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-m-blk", "grid": {"x": 8, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-m2", "grid": {"x": 16, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-m3", "grid": {"x": 24, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-m5", "grid": {"x": 32, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-m6", "grid": {"x": 40, "y": 0, "w": 8, "h": 6}},
        {"kind": "vis", "ref_id": "soc-ov-trend", "grid": {"x": 0, "y": 6, "w": 28, "h": 14}},
        {"kind": "vis", "ref_id": "soc-ov-atk-dist", "grid": {"x": 28, "y": 6, "w": 20, "h": 14}},
        {"kind": "vis", "ref_id": "soc-ov-top-ip", "grid": {"x": 0, "y": 20, "w": 16, "h": 12}},
        {"kind": "vis", "ref_id": "soc-ov-top-tgt", "grid": {"x": 16, "y": 20, "w": 16, "h": 12}},
        {"kind": "vis", "ref_id": "soc-ov-action-dist", "grid": {"x": 32, "y": 20, "w": 16, "h": 12}},
        {"kind": "search", "ref_id": "soc-ov-crit-alr", "tab_id": t_ov_alr, "grid": {"x": 0, "y": 32, "w": 48, "h": 14}},
    ])
]

# Dashboard 2: Security Events
s_ev_tbl, t_ev_tbl = make_search_obj("soc-ev-table", "Normalized Security Events", WAF_DV, [
    "source.ip", "destination.domain", "waf.attack_type", "waf.rule_id", "waf.severity",
    "http.request.method", "url.path", "http.response.status_code", "waf.action", "transaction.id"
], query=CANONICAL_Q)
objects += [
    s_ev_tbl,
    make_dash_obj("soc-dashboard-2-events", "2. Security Events", [
        {"kind": "search", "ref_id": "soc-ev-table", "tab_id": t_ev_tbl, "grid": {"x": 0, "y": 0, "w": 48, "h": 30}},
    ])
]

# Dashboard 3: Threat Investigation
s_inv_rsp, t_inv_rsp = make_search_obj("soc-inv-rsp", "Response History (Traceability)", RSP_DV, ["response_id", "incident_id", "source_ip", "action", "status", "waf_blocklist_present", "verification_detail"])
objects += [
    make_timeline_vis("soc-inv-tl", "Attack Classification Timeline", WAF_DV, "attack.type", query=ATTACK_CLASS_Q),
    make_hbar_vis("soc-inv-urls", "Targeted URLs", WAF_DV, "url.path", query=CANONICAL_Q, color="#A05195"),
    make_hbar_vis("soc-inv-rules", "Matched ModSecurity Rules", WAF_DV, "waf.rule_id", query=f'({CANONICAL_ATTACK_Q}) and not waf.rule_id: ("-" or "403_ENFORCED" or "949110")', color="#F57C00"),
    s_inv_rsp,
    make_dash_obj("soc-dashboard-3-investigation", "3. Threat Investigation", [
        {"kind": "vis", "ref_id": "soc-inv-tl", "grid": {"x": 0, "y": 0, "w": 48, "h": 14}},
        {"kind": "vis", "ref_id": "soc-inv-urls", "grid": {"x": 0, "y": 14, "w": 24, "h": 12}},
        {"kind": "vis", "ref_id": "soc-inv-rules", "grid": {"x": 24, "y": 14, "w": 24, "h": 12}},
        {"kind": "search", "ref_id": "soc-inv-rsp", "tab_id": t_inv_rsp, "grid": {"x": 0, "y": 26, "w": 48, "h": 14}},
    ])
]

# Dashboard 4: Incident Management
s_inc_list, t_inc_list = make_search_obj("soc-inc-list", "SOC Incidents Registry", INC_DV, ["incident_id", "title", "severity", "source_ip", "target", "first_seen", "last_seen", "event_count", "status", "assigned_to", "response_status"], sort_field="updated_at")
s_inc_acts, t_inc_acts = make_search_obj("soc-inc-acts", "Incident Action Audit Log", ACT_DV, ["action_id", "incident_id", "action_type", "actor", "previous_value", "new_value", "details", "status"])
objects += [
    s_inc_list, s_inc_acts,
    make_dash_obj("soc-dashboard-4-incidents", "4. Incident Management", [
        {"kind": "search", "ref_id": "soc-inc-list", "tab_id": t_inc_list, "grid": {"x": 0, "y": 0, "w": 48, "h": 18}},
        {"kind": "search", "ref_id": "soc-inc-acts", "tab_id": t_inc_acts, "grid": {"x": 0, "y": 18, "w": 48, "h": 16}},
    ])
]

# Dashboard 5: Response Center
s_rsp_tbl, t_rsp_tbl = make_search_obj("soc-rsp-tbl", "Automated & Manual Response Events", RSP_DV, ["response_id", "incident_id", "source_ip", "waf_target", "action", "status", "ttl_minutes", "waf_blocklist_present", "verification_detail"])
objects += [
    make_metric_vis("soc-rsp-ok", "Verified Responses", RSP_DV, "Verified", query='status: "VERIFIED"', color="#00A69B"),
    make_metric_vis("soc-rsp-fail", "Failed / Rolled Back", RSP_DV, "Failed", query='status: ("FAILED" or "ROLLED_BACK")', color="#E62727"),
    make_metric_vis("soc-rsp-exp", "Expired Blocks", RSP_DV, "Expired", query='action: "unblock_ttl_expired"', color="#FFA600"),
    s_rsp_tbl,
    make_dash_obj("soc-dashboard-5-response", "5. Response Center", [
        {"kind": "vis", "ref_id": "soc-rsp-ok", "grid": {"x": 0, "y": 0, "w": 16, "h": 6}},
        {"kind": "vis", "ref_id": "soc-rsp-fail", "grid": {"x": 16, "y": 0, "w": 16, "h": 6}},
        {"kind": "vis", "ref_id": "soc-rsp-exp", "grid": {"x": 32, "y": 0, "w": 16, "h": 6}},
        {"kind": "search", "ref_id": "soc-rsp-tbl", "tab_id": t_rsp_tbl, "grid": {"x": 0, "y": 6, "w": 48, "h": 24}},
    ])
]

# Dashboard 6: Security Reports
objects += [
    make_metric_vis("soc-rep-mttd", "Avg MTTD (Seconds)", INC_DV, "Avg MTTD (s)", agg_type="avg", field="mttd_seconds", color="#38bdf8"),
    make_metric_vis("soc-rep-mttr", "Avg MTTR (Seconds)", INC_DV, "Avg MTTR (s)", agg_type="avg", field="mttr_seconds", color="#00A69B"),
    make_pie_vis("soc-rep-sev", "Events by Severity", WAF_DV, "waf.severity", query=CANONICAL_ATTACK_Q, colors={"CRITICAL": "#E62727", "HIGH": "#F57C00", "MEDIUM": "#FFA600", "LOW": "#38bdf8"}),
    make_pie_vis("soc-rep-blkrate", "Security Action Distribution (Block Rate)", WAF_DV, "waf.action", query=CANONICAL_Q),
    make_pie_vis("soc-rep-resrate", "Incident Resolution Rate", INC_DV, "status"),
    make_dash_obj("soc-dashboard-6-reports", "6. Security Reports", [
        {"kind": "vis", "ref_id": "soc-rep-mttd", "grid": {"x": 0, "y": 0, "w": 24, "h": 7}},
        {"kind": "vis", "ref_id": "soc-rep-mttr", "grid": {"x": 24, "y": 0, "w": 24, "h": 7}},
        {"kind": "vis", "ref_id": "soc-rep-sev", "grid": {"x": 0, "y": 7, "w": 16, "h": 14}},
        {"kind": "vis", "ref_id": "soc-rep-blkrate", "grid": {"x": 16, "y": 7, "w": 16, "h": 14}},
        {"kind": "vis", "ref_id": "soc-rep-resrate", "grid": {"x": 32, "y": 7, "w": 16, "h": 14}},
    ])
]

ndjson_content = "\n".join(json.dumps(o) for o in objects) + "\n"
out_ndjson = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "elastic", "kibana", "kibana_soc_dashboards.ndjson")
with open(out_ndjson, "w", encoding="utf-8") as f:
    f.write(ndjson_content)

sftp = siem.open_sftp()
with sftp.file("/tmp/soc_operations_center.ndjson", "w") as f:
    f.write(ndjson_content)
sftp.close()

cmd = f"""curl -s -u {ES_USER}:{ES_PASS} -X POST "http://localhost:5601/api/saved_objects/_import?overwrite=true" -H "kbn-xsrf: true" --form file=@/tmp/soc_operations_center.ndjson"""
stdin, stdout, stderr = siem.exec_command(cmd)
print("KIBANA IMPORT RES:\n", stdout.read().decode())

# Set default route to 1. SOC Overview and enable dark mode
cmd_cfg = f"""curl -s -u {ES_USER}:{ES_PASS} -X POST "http://localhost:5601/api/kibana/settings" \
  -H "kbn-xsrf: true" -H "Content-Type: application/json" \
  -d '{{"changes":{{"defaultRoute":"/app/dashboards#/view/soc-dashboard-1-overview","theme:darkMode":true}}}}'"""
_, o_cfg, _ = siem.exec_command(cmd_cfg)
print("KIBANA SETTINGS:", o_cfg.read().decode().strip()[:300])
siem.close()
