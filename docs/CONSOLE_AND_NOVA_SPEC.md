# ĐẶC TẢ KỸ THUẬT GIAO DIỆN ORBIT SIEM & TRỢ LÝ AI NOVA

**Nền tảng:** ORBIT SIEM — Web Application Security Monitoring & Incident Response Platform  
**Phạm vi:** Máy chủ SIEM/SOC (`192.168.26.155`) — Giao diện điều hành `/ui` (`soc-backend.service`, cổng `8000`), dịch vụ trợ lý AI độc lập (`nova-waf.service`, `127.0.0.1:8001`) và 6 Kibana Dashboards (`:5601`).

---

## 1. Kiến trúc Giao diện Enterprise Design System (`/ui`)

- **Bảng màu chuẩn hóa (Dark Navy Security Console):**
  - Surface: Main `#0B1220`, Panel `#111B2B`, Elevated `#172437`, Border `#26364A`.
  - Brand & Accent: Primary `#38BDF8`, Accent `#2DD4BF`, Secondary `#A78BFA`, Muted `#94A3B8`.
  - Severity ngữ nghĩa nhất quán: Critical `#EF4444`, High `#F97316`, Medium `#EAB308`, Low `#3B82F6`, Info `#64748B`, Healthy `#10B981`.
- **Thư viện đồ thị tự chủ (Zero CDN):** Sử dụng **Chart.js v4.4.8** tự lưu cục bộ tại `/opt/soc-platform/app/ui/static/chart.umd.min.js` (`d:\Waf\static\chart.umd.min.js`), vận hành hoàn toàn nội bộ không phụ thuộc CDN bên ngoài.
- **Khả năng tương thích & Trạng thái UI:** Mọi module Native đều hỗ trợ bố cục responsive (`1440×900` đến `1024×768`), thanh tab bàn phím (ARIA `tablist`), hộp thoại xác nhận chuẩn `<dialog>`, và các trạng thái **Unauthenticated / Loading / Empty / No Data / Error** rõ ràng không chặn luồng làm việc.

---

## 2. Cấu trúc Điều hướng Sidebar & 6 Module Native + 6 Kibana Dashboards

Thanh điều hướng bên trái (thu gọn được) phân 5 nhóm nghiệp vụ SOC thực tế (không tạo mục rỗng hay trang giả lập):

### 2.1. MONITOR
1. **SOC Overview (Native UI — mặc định):**
   - Dữ liệu truy xuất trực tiếp từ `GET /api/overview?range=15m|1h|24h|7d|30d`.
   - **6 KPI phân tách 2 nhóm** (*Security Telemetry*: Normalized Events, Blocked/Alerted, Correlated Alerts; *SOC Operations*: High-Severity Alerts, Open Incidents Current Queue, Verified IP Blocks) kèm định nghĩa chi tiết dạng toggletip theo đúng ranh giới thực thể `Event → Alert → Incident → Response`.
   - **Biểu đồ tương tác (Chart.js self-hosted):** Traffic & Security Action Trends (hỗ trợ thang `Linear` / `Log`, giữ nguyên toàn bộ spike bất thường, click cột để drill-down vào Event Explorer), Security Action Distribution (`ALLOW` / `BLOCK` / `ALERT`), OWASP CRS Rule Distribution (tách biệt Exploit Signature, Protocol Enforcement, Reconnaissance và SOC Blocklist, minh bạch số bản ghi `Unclassified Enforced Blocks`), Incident Status Distribution & Recent Queue, Top Attack Source IPs (click sang IP Investigation), Top Target Websites (click sang Event Explorer).
   - Nút `Kibana Overview` cho phép mở nhanh Dashboard `1. SOC Overview` gốc trên Kibana.
2. **Event Explorer (Native UI):**
   - Phân trang phía backend qua `GET /api/events` (không tải toàn bộ Elasticsearch về trình duyệt).
   - Lọc theo khung thời gian (`15m..30d`, `All`, hoặc khoảng `from_iso/to_iso` từ drill-down), Source IP, HTTP Status, Rule ID, Action, Stream Mode (`Canonical 1:1`, `All Raw`, `ModSecurity`, `Nginx Access`, `Nginx Error`), Target Domain, Attack Type và tìm kiếm toàn văn.
   - **Event Detail Inspector (4 tab):** `Parsed ECS` (có lọc trường), `Raw Log` (bản ghi Filebeat gốc), `JSON Viewer` (tô màu cú pháp + Copy), `Correlations` (liên kết ngược tới Alert, Incident và các companion stream cùng `transaction.id`).
3. **Alert Management (Native UI):**
   - Thực thể độc lập tách khỏi Event và Incident qua `GET/PATCH /api/alerts`, `POST /acknowledge`, `POST /link-incident`.
   - Hàng đợi phân tab (`Active`, `Open`, `Acknowledged`, `Investigating`, `Resolved`, `False Positive`, `All`), lọc theo mức độ, luật `DET-001..006`, trạng thái ACK, IP nguồn, Assignee, Incident liên kết.
   - **Alert Triage Inspector (4 tab):** `Triage & Details` (cập nhật trạng thái, mức độ, người phụ trách, ghi chú, liên kết Incident — **không làm thay đổi trạng thái Incident**), `Evidence` (giải mã trực tiếp `evidence_event_ids` từ `filebeat-*` để mở Event Explorer), `History` (`soc-alert-actions` bất biến), `Raw JSON`.

### 2.2. INVESTIGATE
4. **Threat Investigation (Kibana Dashboard 3):** Nhúng trực tiếp `soc-dashboard-3-investigation` cho các truy vấn KQL chuyên sâu.
5. **IP Investigation (Native UI):** Hồ sơ tổng hợp theo địa chỉ IP (`GET /api/investigations/ip/{ip}`), dòng thời gian khử trùng lặp chuẩn hóa, trạng thái chặn sống trên WAF, nút `Analyze IP with NOVA` và `Block IP`.

### 2.3. DETECTION ENGINEERING
6. **Detection Rules (Native Workbench):**
   - Quản lý trực tiếp 6 luật phát hiện từ `/opt/soc-platform/configs/detection-rules/rules.json` (`DET-001`..`DET-006`) kèm số liệu cảnh báo thật từ `soc-alerts` và vai trò RBAC hiển thị rõ trên topbar (`Operator` vs `Viewer — Read-Only`).
   - Công tắc bật/tắt luật (`switch`), chỉnh sửa ngưỡng đặc thù từng luật (`threshold`, `distinct_threshold`, `high_volume_threshold`), `window_minutes`, `severity`, `confidence`, ánh xạ **MITRE ATT&CK** (`tactic`, `technique_id`, `technique_name`) và ghi chú xử lý **False Positive / CRS Tuning**.
   - **4 tab Workbench:** `Config & Tuning`, `Logic & FP` (giải thích chính xác thuật toán `detection_service.py` và chính sách Auto-Block), `Dry-Run` (chạy mô phỏng trên dữ liệu `filebeat-*` thật với tham số chưa lưu, cam kết `side_effects: "none"`), `Audit` (`soc-detection-actions`).
   - Bảng **Version History & Change Audit** hiển thị toàn bộ bản lưu trữ `history/rules_v*.json` kèm hộp thoại xác nhận **Rollback** an toàn.

### 2.4. RESPOND
7. **Operations & Response (Native Incident Queue & Case Workbench):**
   - Hàng đợi sự cố phân tab (`Open`, `Resolved`, `Closed`, `False Positive`, `All`), hộp thoại `Block IP` chọn TTL (`15m`, `1h`, `24h`, `7d`, `Permanent`), hộp thoại đánh dấu `False Positive` và bảng quản lý `Active WAF Blocklist`.
   - **Incident Detail & Workflow Inspector (5 tab):** `Overview & Workflow` (Attacker Info kèm trạng thái WAF sống, Affected Assets, MITRE pills có thể bấm thẳng sang Detection Engineering, Targeted URLs, thanh chuyển trạng thái tự động bám `ALLOWED_TRANSITIONS`, biểu mẫu Assigned Analyst / Resolution / Closing Reason), `Alerts`, `Timeline`, `Responses` (lịch sử xác minh kép Block/Unblock/TTL), `Notes & Audit` (thêm `INVESTIGATION_NOTE` và xem toàn bộ `soc-incident-actions`).
8. **Incident Management (Kibana Dashboard 4)** & **Response Center (Kibana Dashboard 5):** Bảo toàn đầy đủ 2 dashboard Kibana chuyên sâu.

### 2.5. ADMINISTRATION
9. **System Health (Native Page + Footer Trigger):**
   - Phân tách bảo mật 2 tầng: `GET /api/health` (Public, chỉ trả trạng thái tổng quát `HEALTHY`/`DEGRADED`/`STALE`/`DOWN` và kết nối ES) và `GET /api/health/details` (Operator Only, trả chi tiết 5 thành phần: `ModSecurity Log Ingestion`, `Nginx Log Ingestion`, `SOC Backend & Detection Engine`, `NOVA AI Assistant`, `Elasticsearch Storage & Indices`).
   - Đánh giá trung thực theo độ mới log thực tế (`@timestamp`), độ trễ nạp (`event.ingested - @timestamp`), số lượng tài liệu và trạng thái cluster (`YELLOW` trên cụm 1 node được giải thích rõ không che giấu).
10. **Security Reports (Kibana Dashboard 6):** Bảo toàn `soc-dashboard-6-reports` (Avg MTTD/MTTR, phân bố mức độ và tỷ lệ xử lý).

---

## 3. Nguyên tắc An toàn & Cô lập Lỗi cho NOVA AI

1. **Cách ly tiến trình tuyệt đối (Fault Isolation / Graceful Degradation):**
   - `nova-waf.service` chạy độc lập tại `/opt/waf-nova/` trên `127.0.0.1:8001`; `soc-backend` chỉ proxy nội bộ `/api/nova/*` kèm timeout và bắt toàn bộ ngoại lệ.
   - Tích hợp dạng **Contextual Side Drawer** (mở từ nút `Ask NOVA` hoặc ngay trên từng Event, Alert, Incident, Detection Rule, IP Investigation) — không chiếm vị trí ngang hàng các nghiệp vụ lõi.
   - Khi `nova-waf` dừng, mất mạng hoặc hết quota, giao diện hiển thị trạng thái `NOVA_OFFLINE` / `DEGRADED`, toàn bộ luồng thu thập log, phát hiện, triage và chặn IP WAF vẫn hoạt động bình thường 100%.

2. **Chế độ Chỉ đọc (Read-Only) & Phòng vệ nhiều lớp (Defense-in-Depth):**
   - **Tầng NOVA:** Chỉ cho phép danh sách trắng 9 công cụ chỉ đọc (`get_soc_overview`, `list_incidents`, `get_incident_details`, `investigate_ip`, `investigate_website`, `search_waf_events`, `get_recent_alerts`, `get_blocked_ips`, `get_response_history`) và chặn cứng các mẫu công cụ nguy hiểm (`shell`, `exec`, `bash`, `cmd`, `sudo`, `block`, `unblock`, `delete`, `kill`, `restart`, `write`).
   - **Tầng SOC Backend:** NOVA chỉ dùng khóa `SOC_READONLY_KEY` (`role: readonly`), nên mọi yêu cầu ghi hoặc chặn IP đều bị từ chối `HTTP 403` ở tầng API. Mọi thao tác thay đổi trạng thái hệ thống đều yêu cầu xác nhận từ SOC Operator (Human-in-the-Loop).
   - **Chống Prompt Injection & Ẩn bí mật:** Mọi dữ liệu log/payload WAF được xử lý như *untrusted data*; bí mật lưu riêng tại `/opt/waf-nova/secrets/nova.env` (`chmod 600`) và được lọc ẩn (`secret scrubbing`) trước khi ghi `/opt/waf-nova/logs/audit.log`.
   - **Giới hạn tài nguyên:** `max_concurrent_ai_tasks=2`, `max_tool_rounds=5`, `gemini_timeout_seconds=30`, `tool_timeout_seconds=10`, `max_prompt_length=2000`, `max_tool_output_chars=12000`.
