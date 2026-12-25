# ORBIT SIEM

ORBIT SIEM là nền tảng giám sát an ninh ứng dụng web, phát hiện tương quan mối đe dọa, quản lý vòng đời sự cố và phản ứng chặn địa chỉ IP tự động dành cho hệ thống tường lửa ứng dụng web sử dụng Nginx, ModSecurity và OWASP CRS.

Hệ thống được tổ chức theo kiến trúc đa thành phần độc lập gồm máy chủ xử lý SIEM và giao diện điều hành trung tâm, agent phản ứng cài đặt trực tiếp trên nút WAF, tầng chuẩn hóa và lưu trữ dữ liệu trên Elasticsearch cùng dịch vụ trợ lý điều tra chỉ đọc NOVA AI. Người dùng có thể triển khai riêng từng thành phần lên hạ tầng sẵn có mà không phụ thuộc vào môi trường thử nghiệm cố định.

## Các chức năng chính

Dưới đây là các nhóm chức năng cốt lõi mà ORBIT SIEM cung cấp cho hoạt động giám sát và vận hành an ninh mạng.

**Thu thập và chuẩn hóa nhật ký WAF**

Filebeat đọc đồng thời ba luồng nhật ký từ nút WAF gồm nhật ký kiểm toán đa dòng của ModSecurity, nhật ký truy cập và nhật ký lỗi của Nginx, sau đó gửi qua kết nối HTTPS có xác thực chứng chỉ về Elasticsearch.

Đường ống xử lý `waf-modsec-parser` quét toàn bộ mã luật OWASP CRS khớp trong cùng một giao dịch, chọn mã luật đại diện có mức độ nguy hiểm cao nhất, tách riêng phân loại tấn công với hành động xử lý của WAF và ghi nhận thời điểm nạp thực tế `event.ingested` để tính độ trễ. Tầng khử trùng lặp chuẩn hóa theo từng nguồn nhật ký giúp duy trì mô hình đếm một yêu cầu một sự kiện mà vẫn giữ nguyên toàn bộ dữ liệu gốc phục vụ điều tra.

**Phát hiện và tương quan mối đe dọa**

Bộ máy phát hiện chạy nền định kỳ trên dữ liệu đã chuẩn hóa để nhận diện các hành vi tấn công có chuỗi và có cường độ cao thay vì chỉ dựa vào từng dòng nhật ký rời rạc. Sáu luật cốt lõi từ `DET-001` đến `DET-006` bao phủ phát hiện SQLi đơn lẻ, SQLi lặp cường độ cao, tấn công đa vector, dò quét kết hợp khai thác, khai thác nghiêm trọng như RCE và yêu cầu đáng ngờ đi qua tầng ứng dụng.

Các luật được nạp động từ tệp cấu hình `rules.json`, gắn ánh xạ chiến thuật và kỹ thuật MITRE ATT&CK cùng cơ chế chống sinh cảnh báo trùng lặp.

**Quản lý cảnh báo độc lập**

ORBIT SIEM tách bạch rõ ràng ranh giới nghiệp vụ giữa sự kiện, cảnh báo, sự cố và hành động phản ứng. Mỗi cảnh báo trong hàng đợi có thể được xác nhận, phân công người phụ trách, cập nhật trạng thái và liên kết với sự cố mà không làm thay đổi trạng thái của sự cố liên kết.

Từ màn hình chi tiết cảnh báo, chuyên viên phân tích có thể truy xuất trực tiếp các sự kiện bằng chứng gốc trên Elasticsearch và theo dõi toàn bộ lịch sử thay đổi được lưu bất biến trong chỉ mục `soc-alert-actions`.

**Quản lý vòng đời sự cố**

Các cảnh báo cùng chiến dịch tấn công được gộp tự động vào một hồ sơ sự cố duy nhất kèm cơ chế khóa đồng thời nhằm tránh tạo trùng. Hồ sơ sự cố tập hợp đầy đủ thông tin nguồn tấn công, trạng thái chặn sống trên WAF, tài sản bị nhắm tới, dòng thời gian tấn công, lịch sử phản ứng và ghi chú điều tra.

Vòng đời sự cố tuân thủ chặt chẽ máy trạng thái từ lúc mở mới, điều tra, cô lập, xử lý cho đến đóng hồ sơ hoặc đánh dấu cảnh báo giả, đồng thời tự động tính chỉ số MTTD, MTTR và ghi nhật ký kiểm toán bất biến trong `soc-incident-actions`.

**Kỹ thuật luật phát hiện**

Phân hệ kỹ thuật luật cho phép bật hoặc tắt luật, tinh chỉnh ngưỡng phát hiện, cửa sổ thời gian, mức độ tin cậy, ánh xạ MITRE ATT&CK và ghi chú xử lý cảnh báo giả trực tiếp trên giao diện quản trị với phân quyền chặt chẽ giữa vai trò chỉ đọc và vận hành.

Mỗi lần lưu cấu hình đều tạo bản chụp lịch sử để khôi phục phiên bản khi cần và ghi nhật ký vào `soc-detection-actions`. Chế độ mô phỏng Dry-Run cho phép kiểm thử tham số mới trực tiếp trên dữ liệu Elasticsearch thực tế mà không phát sinh cảnh báo, sự cố hay lệnh chặn nào.

**Phản ứng chặn địa chỉ IP tự động có xác minh kép**

Khi phát hiện sự cố mức nghiêm trọng đáp ứng chính sách an toàn và không nằm trong danh sách trắng bảo vệ hạ tầng, hệ thống tự động gọi WAF Response Agent qua SSH Forced Command sử dụng khóa Ed25519 chỉ cho phép đúng năm thao tác cố định.

Agent ghi tệp danh sách chặn của Nginx theo cơ chế nguyên tử, kiểm tra cấu hình bằng `nginx -t`, tự động hoàn tác nếu phát sinh lỗi và thực hiện xác minh kép trước khi đánh dấu hoàn tất. Hệ thống hỗ trợ khóa chống lặp lệnh, năm mức thời hạn chặn từ 15 phút đến vĩnh viễn cùng tiến trình tự động gỡ chặn khi hết hạn TTL.

**Giám sát sức khỏe hệ thống**

Cơ chế giám sát sức khỏe phân tách rõ điểm cuối công khai tối thiểu và điểm cuối chi tiết dành riêng cho vai trò vận hành. Hệ thống đánh giá tình trạng vận hành theo bốn mức dựa trên trạng thái tiến trình, khả năng kết nối Elasticsearch, độ mới của nhật ký ModSecurity và Nginx, độ trễ nạp thực tế và chu kỳ hoạt động của bộ máy phát hiện.

**Trợ lý điều tra NOVA AI cô lập lỗi**

NOVA AI chạy như một dịch vụ độc lập lắng nghe nội bộ và chỉ được cấp chín công cụ truy vấn chỉ đọc thông qua khóa `SOC_READONLY_KEY`. Trợ lý được tích hợp dưới dạng ngăn kéo điều tra theo ngữ cảnh gắn với từng sự kiện, cảnh báo, sự cố, luật phát hiện và hồ sơ địa chỉ IP, đồng thời lọc ẩn thông tin nhạy cảm trước khi ghi nhật ký kiểm toán. Khi dịch vụ AI ngừng hoạt động hoặc mất kết nối, toàn bộ hệ thống SIEM và WAF vẫn vận hành bình thường.

## Giao diện quản trị

Giao diện quản trị ORBIT SIEM phục vụ trực tiếp tại đường dẫn `/ui`, sử dụng thư viện biểu đồ Chart.js lưu cục bộ không phụ thuộc CDN và tích hợp song song sáu bảng điều khiển Kibana chuyên sâu.

**Tổng quan giám sát SOC**

![Tổng quan giám sát SOC](docs/screenshots/soc-overview.png)

**Trình khám phá sự kiện**

![Trình khám phá sự kiện](docs/screenshots/event-explorer.png)

**Quản lý cảnh báo**

![Quản lý cảnh báo](docs/screenshots/alert-management.png)

**Chi tiết và xử lý sự cố**

![Chi tiết và xử lý sự cố](docs/screenshots/incident-detail.png)

**Kỹ thuật luật phát hiện**

![Kỹ thuật luật phát hiện](docs/screenshots/detection-engineering.png)

**Giám sát sức khỏe hệ thống**

![Giám sát sức khỏe hệ thống](docs/screenshots/system-health.png)


## Cấu trúc mã nguồn

* [`soc-backend/`](soc-backend/) chứa mã nguồn lõi FastAPI, bộ máy phát hiện [`detection_service.py`](soc-backend/app/services/detection_service.py), bộ quản lý phiên bản luật [`rule_manager.py`](soc-backend/app/services/rule_manager.py), tầng khử trùng lặp [`event_dedup.py`](soc-backend/app/services/event_dedup.py), giao diện quản trị [`console.html`](soc-backend/app/ui/console.html), cấu hình luật [`rules.json`](soc-backend/configs/detection-rules/rules.json) và bộ kiểm thử [`test_security.py`](soc-backend/tests/test_security.py).
* [`waf-agent/`](waf-agent/) chứa mã nguồn [`agent.py`](waf-agent/agent.py) cài trên nút Nginx và ModSecurity cùng mẫu cấu hình Nginx, `sudoers` và `authorized_keys`.
* [`nova-ai/`](nova-ai/) chứa dịch vụ trợ lý điều tra cô lập lỗi gồm bộ kiểm soát quyền chỉ đọc [`permissions.py`](nova-ai/app/security/permissions.py), chín công cụ truy vấn [`waf_tools.py`](nova-ai/app/tools/waf_tools.py), bộ lọc bí mật [`audit.py`](nova-ai/app/audit.py) và kiểm thử an toàn [`test_nova_safety.py`](nova-ai/tests/test_nova_safety.py).
* [`elastic/`](elastic/) chứa đường ống chuẩn hóa [`waf-modsec-parser.json`](elastic/pipelines/waf-modsec-parser.json), sáu tệp mapping chỉ mục `soc-*.json`, cấu hình mẫu [`filebeat.yml.example`](elastic/filebeat/filebeat.yml.example) và sáu bảng điều khiển [`kibana_soc_dashboards.ndjson`](elastic/kibana/kibana_soc_dashboards.ndjson).
* [`docs/`](docs/) chứa tài liệu kiến trúc, đặc tả giao diện, đặc tả an toàn NOVA AI và ảnh chụp màn hình thực tế.
* [`deploy/`](deploy/) và [`tests/e2e/`](tests/e2e/) chứa các script triển khai tự động và kịch bản kiểm thử đầu cuối cho môi trường phòng thí nghiệm nhiều máy ảo.

## Cài đặt và vận hành

Mỗi thành phần trong kho mã nguồn đều có thể cài đặt độc lập trên hạ tầng sẵn có của bạn:

1. Nạp đường ống chuẩn hóa `waf-modsec-parser.json`, sáu chỉ mục `soc-*` và bảng điều khiển Kibana vào cụm Elasticsearch theo hướng dẫn tại [`elastic/README.md`](elastic/README.md).
2. Khởi chạy lõi SIEM và giao diện quản trị `/ui`:
   ```bash
   cd soc-backend
   python3 -m venv venv
   source venv/bin/activate
   pip install -r requirements.txt
   cp .env.example .env
   uvicorn app.main:app --host 0.0.0.0 --port 8000
   ```
3. Cài đặt agent phản ứng trên nút Nginx và ModSecurity theo hướng dẫn tại [`waf-agent/README.md`](waf-agent/README.md).
4. Khởi chạy dịch vụ trợ lý NOVA AI độc lập nếu cần hỗ trợ điều tra theo hướng dẫn tại [`nova-ai/README.md`](nova-ai/README.md).
5. Nếu muốn tái lập tự động trên môi trường nhiều máy ảo thử nghiệm, xem hướng dẫn tại [`deploy/README.md`](deploy/README.md).

## Kiểm thử và xác minh

Hệ thống đã được kiểm thử trên môi trường thực tế gồm nút WAF chạy Nginx và ModSecurity, ứng dụng đích OWASP Juice Shop, cụm Elastic Stack 9.5 và máy tấn công Kali Linux với dữ liệu thật:

| Hạng mục kiểm thử | Kết quả | Nội dung xác minh |
| :--- | :--- | :--- |
| Quy trình SOC xuyên suốt | Đạt | Truy vết liên hoàn từ sự kiện tấn công qua luật `DET-001` đến `DET-005`, phân loại cảnh báo độc lập, hồ sơ sự cố, chặn và gỡ chặn IP xác minh kép trên WAF đến khi đóng hồ sơ có MTTD, MTTR và nhật ký kiểm toán. |
| Đối chiếu chỉ số 5 khung thời gian | Đạt | Số liệu khớp hoàn toàn giữa tổng quan SOC, trình khám phá sự kiện, quản lý cảnh báo, hàng đợi sự cố và danh sách chặn WAF ở cả năm mốc `15m`, `1h`, `24h`, `7d` và `30d`, không có lỗi trình duyệt và không gọi tài nguyên CDN bên ngoài. |
| Kiểm thử bảo mật lõi SIEM | 10/10 đạt | Kiểm tra tách quyền y tế công khai và vận hành, khử trùng lặp cùng giây, xác thực `401`, phân quyền `403`, chống tiêm lệnh, cô lập cảnh báo với sự cố, máy trạng thái sự cố, mô phỏng Dry-Run không tác dụng phụ và khôi phục phiên bản luật. |
| Kiểm thử an toàn và cô lập NOVA AI | 3/3 đạt | Kiểm tra danh sách trắng chín công cụ chỉ đọc, ẩn bí mật trong nhật ký và xác minh hệ thống SIEM cùng WAF vẫn vận hành bình thường khi dừng dịch vụ NOVA. |
| Kiểm thử đầu cuối trên phòng thí nghiệm | 10/10 đạt | Kiểm chứng lưu lượng hợp lệ, chống vượt WAF, tinh chỉnh cảnh báo giả, SQLi trong phần thân JSON, tấn công đa vector, tự động chặn RCE, chặn vĩnh viễn kèm gỡ chặn khôi phục `HTTP 200`, năm lớp bảo mật và truy vấn trực tiếp NOVA AI. |
| Bảng điều khiển Kibana | 6/6 đạt | Toàn bộ sáu bảng điều khiển lưu sẵn phản hồi `HTTP 200`. |

## Công nghệ và thư viện sử dụng

| Thành phần | Vai trò trong hệ thống |
| :--- | :--- |
| Nginx, ModSecurity v3 và OWASP CRS | Tường lửa ứng dụng web, phát hiện và ngăn chặn tấn công lớp HTTP |
| Filebeat 9.5 | Thu thập đa dòng ModSecurity cùng nhật ký truy cập và nhật ký lỗi Nginx |
| Elasticsearch 9.5 và Kibana 9.5 | Chuẩn hóa ECS qua Ingest Pipeline, lưu trữ chỉ mục và hiển thị bảng điều khiển |
| Python, FastAPI, Uvicorn và Pydantic | Dịch vụ API lõi SOC, bộ máy phát hiện tương quan, xác thực và kiểm tra lược đồ |
| Chart.js tự lưu cục bộ | Biểu đồ tương tác cho giao diện tổng quan SOC không phụ thuộc CDN |
| OpenSSH Ed25519 Forced Command | Kênh điều phối phản ứng chặn và gỡ chặn địa chỉ IP giới hạn lệnh trên nút WAF |
| Google GenAI SDK và SQLite | Khung suy luận cho dịch vụ NOVA AI và lưu trữ hội thoại cục bộ |
| Pytest, HTTPX và Paramiko | Kiểm thử bảo mật tự động, kiểm thử đầu cuối và hỗ trợ triển khai máy chủ |

## Tài liệu kỹ thuật

* [Kiến trúc hệ thống, chỉ mục dữ liệu và danh mục API](docs/ARCHITECTURE.md)
* [Đặc tả giao diện ORBIT SIEM và cơ chế an toàn NOVA AI](docs/CONSOLE_AND_NOVA_SPEC.md)
* [Hướng dẫn lõi SIEM Backend](soc-backend/README.md)
* [Hướng dẫn WAF Response Agent](waf-agent/README.md)
* [Hướng dẫn dịch vụ NOVA AI](nova-ai/README.md)
* [Hướng dẫn cấu hình Elastic Stack](elastic/README.md)
