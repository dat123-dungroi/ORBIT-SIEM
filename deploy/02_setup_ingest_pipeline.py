import os
import paramiko
import json
from lab_env import load_env, require_env

load_env()
SIEM_HOST = os.getenv('SIEM_HOST', '192.168.26.155')
SIEM_USER = os.getenv('SIEM_SSH_USER', 'ubuntu')
SIEM_PASS = require_env('SIEM_SSH_PASS')
ES_USER = os.getenv('ES_USER', 'elastic')
ES_PASS = require_env('ES_PASS')

ssh = paramiko.SSHClient()
ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
ssh.connect(SIEM_HOST, username=SIEM_USER, password=SIEM_PASS)

# 1. Backup existing pipeline remotely on SIEM node
ssh.exec_command(f"curl -s -k -u {ES_USER}:{ES_PASS} 'https://localhost:9200/_ingest/pipeline/waf-modsec-parser' > /tmp/backup_pipeline_before_soc.json")
print("Backed up existing pipeline to /tmp/backup_pipeline_before_soc.json on SIEM")

# 2. Define enhanced ECS + SOC pipeline (Multi-Rule Priority + Synced Msg + SOC_BLOCKLIST)
pipeline_def = {
    "description": "Enterprise SOC WAF Parser & ECS Normalizer (Multi-Rule Priority + Synced Msg + SOC_BLOCKLIST)",
    "processors": [
        {
            "drop": {
                "description": "Drop standalone boundary marker lines if any",
                "if": "ctx.message != null && ctx.message.startsWith('---') && ctx.message.endsWith('--') && ctx.message.length() < 30"
            }
        },
        {
            "set": {
                "description": "Record real Elasticsearch ingest timestamp without modifying @timestamp",
                "field": "event.ingested",
                "value": "{{_ingest.timestamp}}"
            }
        },
        {
            "grok": {
                "description": "Extract ModSecurity first rule details",
                "field": "message",
                "patterns": [
                    "%{DATA}\\[id \"%{NUMBER:waf.rule_id}\"\\]%{DATA}\\[msg \"%{DATA:waf.msg}\"\\]%{DATA}\\[severity \"%{DATA:waf.severity}\"\\]"
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract transaction unique_id if present",
                "field": "message",
                "patterns": [
                    "%{DATA}\\[unique_id \"%{DATA:transaction.id}\"\\]"
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract full URI (with query string) from Section B or Access Log, fallback to [uri]",
                "field": "message",
                "patterns": [
                    "---B--\\n%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER}",
                    "\"%{WORD:http.request.method} %{NOTSPACE:url.path} HTTP/%{NUMBER}\"",
                    "%{DATA}\\[uri \"%{DATA:url.path}\"\\]"
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract User-Agent from Section B or Access Log",
                "field": "message",
                "patterns": [
                    "User-Agent: %{DATA:user_agent.original}\\r?\\n",
                    "\"%{WORD} %{DATA} HTTP/%{NUMBER}\" %{NUMBER} %{NUMBER} \"%{DATA}\" \"%{DATA:user_agent.original}\""
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract Source IP, Destination IP, Transaction ID",
                "field": "message",
                "patterns": [
                    "%{DATA}\\[client %{IP:source.ip}",
                    ", client: %{IP:source.ip}",
                    "%{DATA}\\] %{NOTSPACE:transaction.id} %{IP:source.ip} %{NUMBER:source.port} %{IP:destination.ip} %{NUMBER:destination.port:int}",
                    "%{IPORHOST:source.ip} - "
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract HTTP response status code",
                "field": "message",
                "patterns": [
                    "HTTP/%{NUMBER} %{NUMBER:http.response.status_code:int}",
                    "\" %{NUMBER:http.response.status_code:int} %{NUMBER} \""
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract real target website from HTTP Host header or Nginx access/error log host field",
                "field": "message",
                "patterns": [
                    "Host: %{NOTSPACE:destination.domain}\\r?\\n",
                    ", host: \"%{DATA:destination.domain}\"",
                    "host=\"%{DATA:destination.domain}\""
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "grok": {
                "description": "Extract WAF listener IP from ModSecurity [hostname] into observer.ip",
                "field": "message",
                "patterns": [
                    "%{DATA}\\[hostname \"%{DATA:observer.ip}\"\\]"
                ],
                "ignore_missing": True,
                "ignore_failure": True
            }
        },
        {
            "drop": {
                "description": "Drop events without source IP to prevent false attribution",
                "if": "ctx.source?.ip == null"
            }
        },
        {
            "script": {
                "description": "Multi-rule extraction, Priority Attack Classification & ECS Normalization",
                "source": """
                    if (ctx.waf == null) { ctx.waf = [:]; }
                    if (ctx.http == null) { ctx.http = [:]; }
                    if (ctx.http.response == null) { ctx.http.response = [:]; }
                    if (ctx.event == null) { ctx.event = [:]; }
                    if (ctx.rule == null) { ctx.rule = [:]; }
                    if (ctx.attack == null) { ctx.attack = [:]; }
                    if (ctx.observer == null) { ctx.observer = [:]; }
                    if (ctx.network == null) { ctx.network = [:]; }
                    if (ctx.url == null) { ctx.url = [:]; }

                    // Detect Nginx native SOC Blocklist enforcement ("access forbidden by rule" in error.log)
                    boolean isSocBlocklist = (ctx.log_type == 'nginx_error' && ctx.message != null && ctx.message.contains('access forbidden by rule'));

                    if (isSocBlocklist) {
                        ctx.waf.action = 'BLOCK';
                        ctx.http.response.status_code = 403;
                        ctx.waf.rule_id = 'SOC_BLOCKLIST';
                        ctx.waf.attack_type = 'SOC IP Blocklist Enforced';
                        ctx.attack.type = 'soc_blocklist';
                        ctx.waf.msg = 'Blocked by SOC Active IP Blocklist (/etc/nginx/soc/blocklist.conf)';
                        ctx.waf.severity = 'CRITICAL';
                        ctx.rule.id = 'SOC_BLOCKLIST';
                        ctx.rule.name = ctx.waf.msg;
                    } else {
                        // Scan ALL matched ModSecurity rule IDs in the transaction
                        List allRules = new ArrayList();
                        if (ctx.message != null) {
                            int idx = 0;
                            while (idx >= 0) {
                                idx = ctx.message.indexOf('[id "', idx);
                                if (idx >= 0) {
                                    int start = idx + 5;
                                    int end = ctx.message.indexOf('"', start);
                                    if (end > start) {
                                        String rid = ctx.message.substring(start, end);
                                        if (!allRules.contains(rid)) {
                                            allRules.add(rid);
                                        }
                                        idx = end + 1;
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }

                        // Select highest-priority real attack rule; anomaly meta-rules (949110/980130) have lowest rank
                        // Reset placeholder '-' / '403_ENFORCED' so pipeline is 100% idempotent on _update_by_query
                        if (ctx.waf.rule_id != null && (ctx.waf.rule_id.equals('-') || ctx.waf.rule_id.equals('403_ENFORCED'))) {
                            ctx.waf.rule_id = null;
                        }
                        String bestRule = ctx.waf.rule_id;
                        int bestRank = 0;
                        for (String rid : allRules) {
                            int rank = 15;
                            if (rid.startsWith('932') || rid.startsWith('933') || rid.startsWith('944')) { rank = 100; }
                            else if (rid.startsWith('942')) { rank = 90; }
                            else if (rid.startsWith('930') || rid.startsWith('931')) { rank = 85; }
                            else if (rid.startsWith('941')) { rank = 80; }
                            else if (rid.startsWith('934') || rid.startsWith('921')) { rank = 75; }
                            else if (rid.startsWith('913') || rid.startsWith('911')) { rank = 60; }
                            else if (rid.startsWith('943')) { rank = 40; }
                            else if (rid.startsWith('920')) { rank = 30; }
                            else if (rid.equals('949110') || rid.equals('980130')) { rank = 5; }
                            if (rank > bestRank) {
                                bestRank = rank;
                                bestRule = rid;
                            }
                        }

                        if (bestRule != null) {
                            ctx.waf.rule_id = bestRule;
                            if (ctx.message != null) {
                                String marker = '[id "' + bestRule + '"]';
                                int rPos = ctx.message.indexOf(marker);
                                if (rPos >= 0) {
                                    int lineEnd = ctx.message.indexOf('[id "', rPos + marker.length());
                                    if (lineEnd < 0) { lineEnd = ctx.message.length(); }
                                    String lineSlice = ctx.message.substring(rPos, lineEnd);
                                    int mPos = lineSlice.indexOf('[msg "');
                                    if (mPos >= 0) {
                                        int mStart = mPos + 6;
                                        int mEnd = lineSlice.indexOf('"', mStart);
                                        if (mEnd > mStart) {
                                            ctx.waf.msg = lineSlice.substring(mStart, mEnd);
                                        }
                                    }
                                    int sPos = lineSlice.indexOf('[severity "');
                                    if (sPos >= 0) {
                                        int sStart = sPos + 11;
                                        int sEnd = lineSlice.indexOf('"', sStart);
                                        if (sEnd > sStart) {
                                            ctx.waf.severity = lineSlice.substring(sStart, sEnd);
                                        }
                                    }
                                }
                            }
                        }
                        if (allRules.size() > 0) {
                            ctx.waf.all_rule_ids = allRules;
                        }

                        // 1. Determine WAF Enforcement Action (separated from Attack Classification)
                        if (ctx.http.response.status_code == 403 || ctx.waf.rule_id == '949110' || allRules.contains('949110') || (ctx.message != null && ctx.message.contains('Access denied with code'))) {
                            ctx.waf.action = 'BLOCK';
                            ctx.http.response.status_code = 403;
                        } else if (ctx.waf.rule_id != null) {
                            ctx.waf.action = 'ALERT';
                        } else {
                            ctx.waf.action = 'ALLOW';
                        }

                        // 2. Classify Attack Type (Human-readable + Normalized slug)
                        String r = ctx.waf.rule_id;
                        if (r != null) {
                            ctx.rule.id = r;
                            ctx.rule.name = ctx.waf.msg;
                            if (r.equals('949110') || r.equals('980130')) {
                                ctx.waf.attack_type = 'Inbound Anomaly Threshold Block';
                                ctx.attack.type = 'anomaly_threshold';
                            } else if (r.equals('403_ENFORCED')) {
                                ctx.waf.attack_type = 'WAF Enforced Block';
                                ctx.attack.type = 'waf_enforced_block';
                            } else if (r.startsWith('911') || r.startsWith('913')) {
                                ctx.waf.attack_type = 'Scanner / Bad Bot Detection';
                                ctx.attack.type = 'scanner';
                            } else if (r.startsWith('920')) {
                                ctx.waf.attack_type = 'Protocol Violation / Bad Host';
                                ctx.attack.type = 'protocol_violation';
                            } else if (r.startsWith('921')) {
                                ctx.waf.attack_type = 'HTTP Request Smuggling / Splitting';
                                ctx.attack.type = 'http_smuggling';
                            } else if (r.startsWith('930')) {
                                ctx.waf.attack_type = 'Local File Inclusion (LFI)';
                                ctx.attack.type = 'lfi';
                            } else if (r.startsWith('931')) {
                                ctx.waf.attack_type = 'Remote File Inclusion (RFI)';
                                ctx.attack.type = 'rfi';
                            } else if (r.startsWith('932')) {
                                ctx.waf.attack_type = 'Remote Code Execution (RCE)';
                                ctx.attack.type = 'rce';
                            } else if (r.startsWith('933')) {
                                ctx.waf.attack_type = 'PHP Code Injection';
                                ctx.attack.type = 'php_injection';
                            } else if (r.startsWith('934')) {
                                ctx.waf.attack_type = 'Node.js / Generic Injection';
                                ctx.attack.type = 'generic_injection';
                            } else if (r.startsWith('941')) {
                                ctx.waf.attack_type = 'Cross-Site Scripting (XSS)';
                                ctx.attack.type = 'xss';
                            } else if (r.startsWith('942')) {
                                ctx.waf.attack_type = 'SQL Injection (SQLi)';
                                ctx.attack.type = 'sql_injection';
                            } else if (r.startsWith('943')) {
                                ctx.waf.attack_type = 'Session / Cookie Violation';
                                ctx.attack.type = 'session_violation';
                            } else if (r.startsWith('944')) {
                                ctx.waf.attack_type = 'JAVA Code Injection';
                                ctx.attack.type = 'java_injection';
                            } else {
                                ctx.waf.attack_type = 'OWASP CRS Rule ' + r;
                                ctx.attack.type = 'crs_rule_' + r;
                            }
                        } else {
                            if (ctx.waf.action == 'BLOCK') {
                                ctx.waf.attack_type = 'WAF Enforced Block';
                                ctx.waf.rule_id = '403_ENFORCED';
                                ctx.waf.msg = 'HTTP 403 Forbidden - Critical Enforced by ModSecurity';
                                ctx.waf.severity = 'CRITICAL';
                                ctx.rule.id = '403_ENFORCED';
                                ctx.rule.name = ctx.waf.msg;
                                ctx.attack.type = 'waf_enforced_block';
                            } else {
                                ctx.waf.attack_type = 'Benign / Normal Traffic';
                                ctx.waf.rule_id = '-';
                                ctx.waf.msg = 'Normal Web Traffic (Passed)';
                                ctx.waf.severity = 'Notice';
                                ctx.attack.type = 'benign';
                            }
                        }
                    }

                    // 3. Fallback, Severity Normalization & ECS standard fields
                    if (ctx.url.path == null) { ctx.url.path = '/'; }
                    if (ctx.waf.msg == null) { ctx.waf.msg = ctx.waf.attack_type; }
                    if (ctx.rule.name == null && ctx.waf.rule_id != '-') { ctx.rule.name = ctx.waf.msg; }

                    // Map ModSecurity syslog numeric severity (0-5) to readable SOC labels
                    String rawSev = ctx.waf.severity != null ? ctx.waf.severity.toString().trim().toUpperCase() : '';
                    if (ctx.waf.action == 'ALLOW') {
                        ctx.waf.severity = 'INFO';
                    } else if (rawSev.equals('0') || rawSev.equals('1') || rawSev.equals('2') || rawSev.equals('EMERGENCY') || rawSev.equals('ALERT') || rawSev.equals('CRITICAL')) {
                        ctx.waf.severity = 'CRITICAL';
                    } else if (rawSev.equals('3') || rawSev.equals('ERROR') || rawSev.equals('HIGH')) {
                        ctx.waf.severity = 'HIGH';
                    } else if (rawSev.equals('4') || rawSev.equals('WARNING') || rawSev.equals('MEDIUM')) {
                        ctx.waf.severity = 'MEDIUM';
                    } else {
                        ctx.waf.severity = 'LOW';
                    }

                    ctx.waf.mode = 'blocking';
                    ctx.network.protocol = 'http';
                    ctx.observer.name = ctx.host?.name != null ? ctx.host.name : 'ubuntuwaf';

                    if (ctx.log_type == 'modsecurity_audit') {
                        ctx.event.dataset = 'waf.modsecurity';
                    } else if (ctx.log_type == 'nginx_error') {
                        ctx.event.dataset = 'waf.nginx_error';
                    } else if (ctx.log_type == 'nginx_access') {
                        ctx.event.dataset = 'waf.nginx_access';
                    }

                    ctx.event.action = ctx.waf.action.toLowerCase();
                    if (ctx.waf.action == 'BLOCK') {
                        ctx.event.kind = 'alert';
                        ctx.event.category = ['web', 'intrusion_detection'];
                        ctx.event.type = ['denied'];
                        ctx.event.outcome = 'success';
                        ctx.event.severity = 3;
                        if (ctx.attack.type == 'rce' || ctx.attack.type == 'sql_injection' || ctx.attack.type == 'lfi' || ctx.attack.type == 'soc_blocklist') {
                            ctx.event.severity = 4;
                        }
                    } else if (ctx.waf.action == 'ALERT') {
                        ctx.event.kind = 'alert';
                        ctx.event.category = ['web', 'intrusion_detection'];
                        ctx.event.type = ['indicator'];
                        ctx.event.outcome = 'unknown';
                        ctx.event.severity = 2;
                    } else {
                        ctx.event.kind = 'event';
                        ctx.event.category = ['web'];
                        ctx.event.type = ['allowed'];
                        ctx.event.outcome = (ctx.http.response.status_code != null && ctx.http.response.status_code < 400) ? 'success' : 'failure';
                        ctx.event.severity = 1;
                    }

                    if (ctx.transaction?.id != null) {
                        ctx.event.id = ctx.transaction.id;
                    }
                """
            }
        }
    ]
}

sftp = ssh.open_sftp()
with sftp.file('/tmp/pipeline_module1.json', 'w') as f:
    f.write(json.dumps(pipeline_def))
sftp.close()

stdin, stdout, stderr = ssh.exec_command(f"curl -s -k -u {ES_USER}:{ES_PASS} -X PUT 'https://localhost:9200/_ingest/pipeline/waf-modsec-parser' -H 'Content-Type: application/json' -d @/tmp/pipeline_module1.json")
print("PIPELINE UPDATE:", stdout.read().decode('utf-8'))

# 3. Create SOC Indices with strict mappings (Module 1 & 4)
indices = {
    "soc-alerts": {
        "mappings": {
            "dynamic": "false",
            "properties": {
                "@timestamp": {"type": "date"},
                "alert_id": {"type": "keyword"},
                "rule_id": {"type": "keyword"},
                "rule_name": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "severity": {"type": "keyword"},
                "confidence": {"type": "integer"},
                "source_ip": {"type": "ip"},
                "target": {"type": "keyword"},
                "attack_types": {"type": "keyword"},
                "event_count": {"type": "integer"},
                "first_seen": {"type": "date"},
                "last_seen": {"type": "date"},
                "description": {"type": "text"},
                "evidence_event_ids": {"type": "keyword"},
                "evidence_urls": {"type": "keyword"},
                "waf_rule_ids": {"type": "keyword"},
                "incident_id": {"type": "keyword"},
                "status": {"type": "keyword"}
            }
        }
    },
    "soc-incidents": {
        "mappings": {
            "dynamic": "false",
            "properties": {
                "incident_id": {"type": "keyword"},
                "dedup_key": {"type": "keyword"},
                "title": {"type": "text", "fields": {"keyword": {"type": "keyword"}}},
                "severity": {"type": "keyword"},
                "status": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "target": {"type": "keyword"},
                "attack_types": {"type": "keyword"},
                "detection_rules": {"type": "keyword"},
                "alert_ids": {"type": "keyword"},
                "evidence_event_ids": {"type": "keyword"},
                "waf_rule_ids": {"type": "keyword"},
                "urls": {"type": "keyword"},
                "first_seen": {"type": "date"},
                "last_seen": {"type": "date"},
                "event_count": {"type": "integer"},
                "alert_count": {"type": "integer"},
                "response_status": {"type": "keyword"},
                "response_id": {"type": "keyword"},
                "assigned_to": {"type": "keyword"},
                "notes": {"type": "text"},
                "created_at": {"type": "date"},
                "updated_at": {"type": "date"},
                "contained_at": {"type": "date"},
                "resolved_at": {"type": "date"},
                "mttd_seconds": {"type": "float"},
                "mttr_seconds": {"type": "float"}
            }
        }
    },
    "soc-incident-actions": {
        "mappings": {
            "dynamic": "false",
            "properties": {
                "@timestamp": {"type": "date"},
                "action_id": {"type": "keyword"},
                "incident_id": {"type": "keyword"},
                "action_type": {"type": "keyword"},
                "actor": {"type": "keyword"},
                "previous_value": {"type": "keyword"},
                "new_value": {"type": "keyword"},
                "details": {"type": "text"},
                "response_id": {"type": "keyword"},
                "status": {"type": "keyword"}
            }
        }
    },
    "soc-response-events": {
        "mappings": {
            "dynamic": "false",
            "properties": {
                "@timestamp": {"type": "date"},
                "response_id": {"type": "keyword"},
                "idempotency_key": {"type": "keyword"},
                "incident_id": {"type": "keyword"},
                "source_ip": {"type": "ip"},
                "waf_target": {"type": "keyword"},
                "action": {"type": "keyword"},
                "status": {"type": "keyword"},
                "reason": {"type": "text"},
                "severity": {"type": "keyword"},
                "ttl_minutes": {"type": "integer"},
                "expires_at": {"type": "date"},
                "requested_by": {"type": "keyword"},
                "requested_at": {"type": "date"},
                "applied_at": {"type": "date"},
                "verified_at": {"type": "date"},
                "unblocked_at": {"type": "date"},
                "verification_detail": {"type": "text"},
                "waf_blocklist_present": {"type": "boolean"},
                "waf_probe_http_code": {"type": "integer"},
                "error_message": {"type": "text"}
            }
        }
    }
}

sftp = ssh.open_sftp()
for idx_name, mapping in indices.items():
    with sftp.file(f'/tmp/idx_{idx_name}.json', 'w') as f:
        f.write(json.dumps(mapping))
sftp.close()

for idx_name in indices:
    cmd = f"curl -s -k -u {ES_USER}:{ES_PASS} -X PUT 'https://localhost:9200/{idx_name}' -H 'Content-Type: application/json' -d @/tmp/idx_{idx_name}.json"
    stdin, stdout, stderr = ssh.exec_command(cmd)
    print(f"CREATE {idx_name}:", stdout.read().decode('utf-8'))

ssh.close()
