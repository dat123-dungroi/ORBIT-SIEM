# KIẾN TRÚC KỸ THUẬT HỆ THỐNG ORBIT SIEM
## WEB APPLICATION SECURITY MONITORING & INCIDENT RESPONSE PLATFORM

**Nền tảng:** ORBIT SIEM — Web Application Security Monitoring & Incident Response Platform  
**Phạm vi:** Log Engineering & ECS Normalization, Per-Source Deduplication, Detection & Correlation Engine (6 Rules + Versioning + Dry-Run), Event Explorer, Alert Management, Incident Detail & Workflow, Automated WAF Response (SSH Forced Command + Double Verification), 3-Tier System Health, Enterprise Web Console (`/ui`), 6 Kibana Dashboards và NOVA AI (Read-Only, Fault-Isolated).

---

## 1. Tổng quan Luồng Dữ liệu & Kiến trúc Hệ thống

ORBIT SIEM vận hành theo quy trình nghiệp vụ SOC khép kín, tách bạch ranh giới 4 thực thể **`Event → Alert → Incident → Response`**:

> **WAF Traffic (Nginx + ModSecurity + OWASP CRS) → Filebeat 9.5 (Multiline TLS) → Elasticsearch Ingest Pipeline (`waf-modsec-parser` + `event.ingested`) → Per-Source Canonical Dedup → Detection & Correlation Engine (`rules.json`) → Independent Alert Triage (`soc-alerts`) → Incident Case Lifecycle (`soc-incidents`) → Policy Evaluation → WAF Response Agent (SSH Forced Command) → Double Verification (`soc-response-events`) → Audit Trail & Reporting**

```mermaid
flowchart LR
    subgraph Client["Mạng Kiểm thử (192.168.26.0/24)"]
        KALI["Client / Kali Linux\n192.168.26.135"]
    end

    subgraph WAFNode["WAF Node - ubuntuwaf (192.168.26.152)"]
        NGINX["Nginx 1.28.3\n+ SOC Blocklist\n(/etc/nginx/soc/blocklist.conf)\n+ $host access log"]
        MODSEC["ModSecurity v3\n+ OWASP CRS 3.3.8\n(SecRuleEngine On)"]
        FB["Filebeat 9.5.5\n(3 Log Streams: ModSec,\nNginx Access, Nginx Error)"]
        AGENT["WAF Response Agent\n/opt/waf-agent/agent.py\n(SSH Forced Command)"]
    end

    subgraph Backend["Ứng dụng được bảo vệ"]
        WEB["OWASP Juice Shop\n192.168.26.154\n(UFW + DOCKER-USER FW)"]
    end

    subgraph SIEMNode["SIEM & SOC Node - ubuntu (192.168.26.155)"]
        ES["Elasticsearch 9.5.5\nPipeline: waf-modsec-parser\nIndices: filebeat-*, soc-*"]
        KIB["Kibana 9.5.5\n6 SOC Dashboards (:5601)"]
        SOCAPI["ORBIT SIEM Backend & UI\nFastAPI + Uvicorn (:8000)\nChart.js Self-Hosted (/static)"]
        NOVA["NOVA AI Microservice\n127.0.0.1:8001\n9 Read-Only Tools + SQLite"]
    end

    KALI -->|"HTTP Traffic / Attacks"| NGINX
    NGINX --> MODSEC
    MODSEC -->|"Valid Requests"| WEB
    MODSEC -->|"modsec_audit.log\nerror.log / access.log"| FB
    FB -->|"HTTPS + TLS CA"| ES
    ES <--> KIB
    ES <-->|"HTTPS + TLS CA"| SOCAPI
    SOCAPI -->|"SSH Ed25519 Forced Cmd\n(block/unblock/status/list)"| AGENT
    AGENT -->|"Atomic Write + nginx -t\n+ Reload / Rollback"| NGINX
    SOCAPI <-->|"Fault-Isolated Proxy"| NOVA
    NOVA -.->|"SOC_READONLY_KEY"| SOCAPI
```

### Hạ tầng & Phiên bản Phần mềm

| Máy chủ | IP | Hệ điều hành | Dịch vụ / Thành phần | Trạng thái |
|---|---|---|---|---|
| **WAF (`ubuntuwaf`)** | `192.168.26.152` | Ubuntu 24.04 | Nginx `1.28.3` + ModSecurity + OWASP CRS `3.3.8` | `active` (Blocking) |
| **WAF (`ubuntuwaf`)** | `192.168.26.152` | Ubuntu 24.04 | Filebeat `9.5.5` + WAF Response Agent (`soc-agent`) | `active` (SSH Forced Cmd) |
| **Web Server** | `192.168.26.154` | Linux | OWASP Juice Shop (sau `UFW + DOCKER-USER`) | `active` |
| **SIEM (`ubuntu`)** | `192.168.26.155` | Ubuntu 22.04 | Elasticsearch `9.5.5` + Kibana `9.5.5` (Basic) | `active` (`:9200`, `:5601`) |
| **SIEM (`ubuntu`)** | `192.168.26.155` | Ubuntu 22.04 | `soc-backend.service` (FastAPI + Native Web UI) | `active` (`:8000`) |
| **SIEM (`ubuntu`)** | `192.168.26.155` | Ubuntu 22.04 | `nova-waf.service` (Read-Only AI Microservice) | `active` (`127.0.0.1:8001`) |

---

## 2. Thiết kế Dữ liệu, Chuẩn hóa ECS & Khử trùng lặp

### 2.1. Thu thập & Chuẩn hóa (`01_setup_filebeat.py`, `02_setup_ingest_pipeline.py`)
- **Filebeat 9.5** gom 3 luồng log từ máy WAF: `modsec_audit.log` (`multiline` theo `^---[a-zA-Z0-9]+---A--`), `/var/log/nginx/error.log` và `/var/log/nginx/access.log` (đã bổ sung `host="$host"` vào `log_format` để mọi bản ghi access mới đều có `destination.domain`).
- **Ingest Pipeline `waf-modsec-parser`:**
  - Trích toàn bộ mã luật CRS trong giao dịch (`waf.all_rule_ids`), chọn mã luật đại diện ưu tiên cao nhất (`RCE > SQLi > LFI/RFI > XSS > Scanner > Session > Protocol > 949110`).
  - Ghi nhận thời điểm nạp thực tế vào trường `event.ingested` (kiểu `date`) tách biệt hoàn toàn với `@timestamp` gốc, cho phép tính độ trễ nạp thực tế `ingestion_latency_ms = event.ingested - @timestamp` mà không ước lượng dữ liệu lịch sử.
  - Phân tách rõ `Attack Classification` (OWASP CRS Rule Category) và `Security Action` (`ALLOW`, `ALERT`, `BLOCK`).

### 2.2. Mô hình Khử trùng lặp theo từng nguồn log (`event_dedup.py`)
- **Mô hình đếm Canonical 1-request-1-event:**
  - Bảo toàn nguyên vẹn cả 3 luồng log thô trong `filebeat-*` phục vụ điều tra sâu.
  - Ở tầng thống kê và Event Explorer (`dataset=canonical`), hợp nhất chính xác theo điều kiện: `waf.modsecurity` + `waf.nginx_access (waf.action=ALLOW)` + `waf.nginx_error (waf.rule_id=SOC_BLOCKLIST)` để không nhân 3 cùng một request bị chặn.
- **Định danh chống đụng độ cùng giây (`event_fingerprint`):** Không dùng khóa `source_ip|target` toàn cục; dùng `transaction.id` cho ModSecurity và cặp `log.file.inode + log.offset` cho Nginx Access/Error để không gộp nhầm các request khác nhau phát sinh trong cùng một giây.

### 2.3. Hệ thống 7 Chỉ mục Elasticsearch (`dynamic: false`)

| Chỉ mục | Vai trò nghiệp vụ |
|---|---|
| `filebeat-*` | Log WAF chuẩn hóa ECS + raw log gốc (`waf.modsecurity`, `waf.nginx_access`, `waf.nginx_error`) |
| `soc-alerts` | Cảnh báo tương quan độc lập (`DET-001`..`DET-006`) kèm trạng thái triage, ACK, assignee, `evidence_event_ids` |
| `soc-alert-actions` | Nhật ký kiểm toán bất biến cho mọi thao tác triage/ACK/liên kết trên Alert |
| `soc-incidents` | Hồ sơ sự cố kèm trạng thái máy trạng thái, `mttd_seconds`, `mttr_seconds`, `resolution`, `closing_reason`, `closed_at` |
| `soc-incident-actions` | Nhật ký kiểm toán bất biến cho vòng đời Incident, `INVESTIGATION_NOTE` và phản ứng WAF |
| `soc-response-events` | Lịch sử thực thi và xác minh kép lệnh `block`, `unblock`, `unblock_ttl_expired` trên WAF |
| `soc-detection-actions` | Nhật ký kiểm toán bất biến cho mọi thao tác bật/tắt, chỉnh ngưỡng và Rollback trên `rules.json` |

---

## 3. Detection Engineering & 6 Luật Phát hiện (`rules.json`)

Bộ máy phát hiện chạy nền mỗi 10 giây trong `soc-backend.service`, nạp động và kiểm tra schema Pydantic từ `/opt/soc-platform/configs/detection-rules/rules.json` (có fallback *last-known-good* nếu file lỗi).

| Rule ID | Tên phát hiện | Trường ngưỡng & Cửa sổ | Severity | Confidence | MITRE ATT&CK | Auto-Block |
|---|---|---|---|---|---|---|
| `DET-001` | Single SQLi Detection | `threshold >= 1` / `10m` | `medium` | `75%` | `T1190` (Initial Access) | Không |
| `DET-002` | Repeated SQLi | `threshold >= 5` / `1m` | `high` | `85%` | `T1190` (Initial Access) | Không |
| `DET-003` | Multi-Vector Attack | `distinct_threshold >= 3` / `5m` | `high` | `85%` | `T1190` (Initial Access) | Không |
| `DET-004` | Reconnaissance Followed by Exploitation | `threshold >= 1` / `10m` | `high` | `80%` | `T1595.002` (Reconnaissance) | Không |
| `DET-005` | Critical Exploitation Attempt | RCE `>= 1` hoặc `high_volume_threshold >= 10` / `2m` | `critical` | `92%` | `T1059` (Execution) | **Có** (TTL 15m) |
| `DET-006` | Suspicious Requests Reaching Backend | `threshold >= 1` (`ALERT` + HTTP `200`/`500`) / `10m` | `high` | `75%` | `T1562` (Defense Evasion) | Không |

- **Version History & Rollback:** Mọi lần chỉnh sửa đều lưu bản chụp nguyên tử vào `/opt/soc-platform/configs/detection-rules/history/rules_v*.json`, tăng số phiên bản và ghi nhật ký vào `soc-detection-actions`. Rollback kiểm tra hợp lệ snapshot cũ trước khi khôi phục.
- **Dry-Run Không Tác dụng phụ:** `POST /api/detections/rules/{id}/test` chạy `evaluate_rules()` thuần trên dữ liệu thật trong `filebeat-*` (hỗ trợ tham số override chưa lưu) và cam kết `side_effects: "none"` — tuyệt đối không tạo Alert, Incident hay lệnh chặn WAF.

---

## 4. Phản ứng Tự động & Bảo mật WAF Response Agent

- **SSH Forced Command (`03_setup_waf_agent.py`):** Tài khoản `soc-agent` sử dụng khóa Ed25519 riêng (`/opt/soc-platform/secrets/waf_agent_ed25519`, `chmod 600`) bị khóa cứng chỉ chạy `/usr/bin/python3 /opt/waf-agent/agent.py` với 5 thao tác (`block`, `unblock`, `status`, `list`, `cleanup-expired`); từ chối mọi lệnh shell tùy ý.
- **Ghi nguyên tử & Rollback Nginx:** Kiểm tra IP qua `ipaddress`, kiểm tra Allowlist hạ tầng (`127.0.0.1`, `::1`, `192.168.26.1/2/152/154/155/254`), sao lưu `.bak`, ghi `/etc/nginx/soc/blocklist.conf`, bắt buộc `nginx -t` (tự rollback nếu lỗi), `systemctl reload nginx` và xác minh kép (`VERIFIED`).
- **TTL & Idempotency:** Hỗ trợ `idempotency_key` chống lặp lệnh, 5 mức thời hạn (`15m`, `1h`, `24h`, `7d`, `Permanent ttl=0`) và tiến trình nền gỡ IP hết hạn mỗi 60 giây.

---

## 5. Danh mục REST API (`http://192.168.26.155:8000`)

Xác thực bằng `X-SOC-API-Key` hoặc `Authorization: Bearer <token>` sử dụng `hmac.compare_digest`, phân tách chặt 2 vai trò: **Operator (`SOC_API_KEY`)** và **Viewer (`SOC_READONLY_KEY`)**.

| Nhóm | Method & Endpoint | Phân quyền | Chức năng |
|---|---|---|---|
| **Health & Auth** | `GET /api/health` | Public | Trạng thái tổng quát tối thiểu (`HEALTHY`/`DEGRADED`/`STALE`/`DOWN`), không lộ cấu trúc nội bộ |
| | `GET /api/health/details` | Operator | Chi tiết 5 tầng: ModSecurity, Nginx, Elasticsearch, Backend/Detection, NOVA AI |
| | `GET /api/auth/whoami` | Viewer / Operator | Trả về `username` và `role` (`admin` / `readonly`) |
| **Overview** | `GET /api/overview?range=` | Viewer / Operator | Toàn bộ 6 KPI, Trends, Action Distribution, CRS Distribution, Top IPs/Targets, Reconciliation (`15m..30d`) |
| **Event Explorer** | `GET /api/events` | Viewer / Operator | Tìm kiếm & phân trang log phía backend (`range`, `source_ip`, `status_code`, `rule_id`, `action`, `dataset`, `domain`, `q`) |
| | `GET /api/events/{event_id}` | Viewer / Operator | Chi tiết sự kiện gồm `raw_log`, `parsed_ecs`, `raw_json`, liên kết Alert/Incident & companion streams |
| **Alert Management** | `GET /api/alerts` | Viewer / Operator | Hàng đợi cảnh báo phân trang độc lập kèm facets theo trạng thái & ACK |
| | `GET /api/alerts/{id}` & `/actions` | Viewer / Operator | Chi tiết Alert, giải mã `evidence_event_ids` từ `filebeat-*` và lịch sử `soc-alert-actions` |
| | `PATCH /api/alerts/{id}` | Operator | Triage trạng thái/mức độ/assignee/ghi chú độc lập (không làm thay đổi Incident) |
| | `POST /api/alerts/{id}/acknowledge` & `/link-incident` | Operator | Xác nhận (ACK) cảnh báo hoặc liên kết sang một Incident |
| **Incident Management** | `GET /api/incidents` & `/{id}` | Viewer / Operator | Danh sách và thông tin sự cố |
| | `GET /api/incidents/{id}/detail` | Viewer / Operator | Hồ sơ tổng hợp: Related Alerts, Attacker Info + WAF live, Affected Assets, Attack Timeline, Response History, Notes & Audit |
| | `POST /api/incidents` & `PATCH /{id}` | Operator | Tạo/gộp sự cố; cập nhật trạng thái theo `ALLOWED_TRANSITIONS`, `assigned_to`, `resolution`, `closing_reason` |
| | `POST /api/incidents/{id}/notes` & `GET /{id}/actions` | Op / Viewer | Ghi `INVESTIGATION_NOTE` và truy xuất Audit Trail bất biến `soc-incident-actions` |
| **Detection Engineering** | `GET /api/detections/rules`, `/history`, `/audit` | Viewer / Operator | Đọc 6 luật `rules.json` + telemetry thực, danh sách snapshot và nhật ký `soc-detection-actions` |
| | `PUT /api/detections/rules/{id}` | Operator | Bật/tắt hoặc tinh chỉnh ngưỡng, cửa sổ, MITRE, ghi chú FP (lưu snapshot & tăng phiên bản) |
| | `POST /api/detections/rules/{id}/test` | Operator | Dry-Run mô phỏng luật trên `filebeat-*` thực tế (`side_effects: "none"`) |
| | `POST /api/detections/rules/rollback/{ver}` & `/run` | Operator | Khôi phục phiên bản snapshot an toàn / chạy chu kỳ quét phát hiện ngay |
| **Investigation & Response** | `GET /api/investigations/ip/{ip}` & `/website` | Viewer / Operator | Hồ sơ truy vết IP (timeline chuẩn hóa + trạng thái WAF sống) & điều tra theo tên miền |
| | `GET /api/responses`, `/blocked-ips`, `/{id}` | Viewer / Operator | Lịch sử phản ứng và danh sách IP đang bị chặn thực tế trên WAF |
| | `POST /api/responses/block` & `/unblock` | Operator | Thực thi chặn/gỡ chặn IP qua SSH Forced Command có xác minh kép |
| **Web UI & NOVA** | `GET /ui` & `/static/chart.umd.min.js` | Public UI (API Key) | Giao diện Enterprise ORBIT SIEM & gói Chart.js self-hosted |
| | `GET/POST/DELETE /api/nova/*` | Viewer / Operator | Proxy cô lập lỗi tới `nova-waf.service` (`127.0.0.1:8001`) |

---

## 6. Vận hành, Sao lưu & Khôi phục

- **Quản lý dịch vụ trên SIEM (`192.168.26.155`):**
  ```bash
  sudo systemctl status soc-backend nova-waf elasticsearch kibana
  sudo journalctl -u soc-backend -n 50 --no-pager
  ```
- **Sao lưu đã lưu trên SIEM:**
  - Các bản sao lưu mã nguồn theo từng giai đoạn trong `/opt/soc-platform/backups/` (`pre_phase1_*.tar.gz`, `pre_phase2_*.tar.gz`, `pre_m31..m34_*.tar.gz`).
  - Lịch sử cấu hình luật phát hiện: `/opt/soc-platform/configs/detection-rules/history/rules_v*.json`.
  - Xuất 6 Kibana Dashboards (34 Saved Objects): `kibana_soc_dashboards.ndjson`.
  - Sao lưu cấu hình Nginx gốc trên WAF: `/etc/nginx/sites-available/default.bak.soc` và `/etc/nginx/soc/blocklist.conf.bak`.
- **Giới hạn ghi nhận khách quan:**
  - Cụm Elasticsearch chạy 1 node nên trạng thái cluster là `YELLOW` (replica shards chưa được phân bổ theo thiết kế 1 node; giao diện System Health hiển thị và giải thích minh bạch).
  - Môi trường lab mạng nội bộ `192.168.26.0/24` không có dữ liệu GeoIP công cộng (trường `geoip` trả `null` và hiển thị trung thực `LAN`).
  - Dịch vụ `soc-backend` mở cổng `8000` qua HTTP trong mạng lab cô lập; khi đưa lên production cần đặt reverse proxy TLS/HTTPS và giới hạn tường lửa theo dải IP quản trị SOC.
