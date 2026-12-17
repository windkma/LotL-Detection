# Nguồn raw dataset

Giữ nguyên các file log và archive tải về trong từng thư mục nguồn. Các file CSV
gộp ở cấp `data/raw/` là kết quả trích xuất, không thay thế log gốc.

| Thư mục | Nguồn | Dữ liệu hiện có |
| --- | --- | --- |
| `nextron_evtx_baseline/` | [Nextron evtx-baseline](https://github.com/NextronSystems/evtx-baseline) · [Release v0.8.5](https://github.com/NextronSystems/evtx-baseline/releases/tag/v0.8.5) · [all-evtx.tgz](https://github.com/NextronSystems/evtx-baseline/releases/download/v0.8.5/all-evtx.tgz) | Archive gốc và 2.239 EVTX, gồm 7 file Sysmon Operational. Hoạt động cài đặt phần mềm và sử dụng máy bình thường trong các môi trường Windows lab. |
| `acer_nitro5/` | Người dùng tự thu thập trên máy Acer Nitro 5 | `sysmon_event1.evtx`; không có URL công khai. |
| `splunk_botsv1/` | [Splunk BOTSv1](https://github.com/splunk/botsv1) · [Sysmon JSON.gz](https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.XmlWinEventLog-Microsoft-Windows-Sysmon-Operational.json.gz) | `botsv1_sysmon.json.gz`; nhiều Event ID, có hoạt động tấn công. |
| `splunk_botsv2/` | [Splunk BOTSv2](https://github.com/splunk/botsv2) · [Full dataset](https://s3.amazonaws.com/botsdataset/botsv2/botsv2_data_set.tgz) | `botsv2_sysmon_event1.csv`: bản export Splunk do người dùng cung cấp, khoảng 1,06 GB, chứa XML Sysmon Event ID 1. Tập kiểm thử có nhãn được lưu tại `data/test/botsv2.csv.gz`. |
| `splunk_botsv3/` | [Splunk BOTSv3](https://github.com/splunk/botsv3) | Chưa có file. |
| `splunk_attack_data/` | [Splunk Attack Data](https://github.com/splunk/attack_data) | 3 file log mô phỏng hành vi tấn công. |
| `otrf_security_datasets/` | [OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) · [Windows atomic datasets](https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows) | 12 archive ZIP của các kịch bản tấn công; không coi toàn bộ capture là lành tính. |
| `mitre_attack_evals/` | [OTRF detection-hackathon-apt29](https://github.com/OTRF/detection-hackathon-apt29) · [Day 1](https://github.com/OTRF/detection-hackathon-apt29/tree/master/datasets/day1) · [Day 2](https://github.com/OTRF/detection-hackathon-apt29/tree/master/datasets/day2) | 2 archive APT29 evaluation; nguồn phân phối là OTRF. |
| `hayabusa_samples/` | [Yamato Security hayabusa-sample-evtx](https://github.com/Yamato-Security/hayabusa-sample-evtx) | 8 EVTX mẫu phục vụ kiểm tra phát hiện tấn công. |

## Dataset gộp

- `synthetic_empirical_pairs.csv.gz`: 75.000 dòng bootstrap từ 4.842 sự kiện
  Nextron thuộc 4 capture, giữ phân bố dòng lệnh/quan hệ/hash/thời gian quan sát
  được. Không dùng BOTS làm nguồn train. Capture còn lại dành cho calibration.
  Đây là profile mặc định mới của `generate_standalone_synthetic_baseline.py`;
  75.000 dòng không phải 75.000 quan sát thực độc lập. Xem
  [thực nghiệm](../../reports/empirical_synthetic/summary.md).

- `process_pairs.csv.gz`: dataset gộp các nguồn trước đây; chứa các capture tấn công.
- `nextron_pairs.csv.gz`: các cặp tiến trình Sysmon 1 được trích xuất từ Nextron.
  Mỗi capture có DatasetId riêng để tránh ghép tiến trình giữa các máy hoặc lần thu thập.
- `synthetic_benign_pairs.csv.gz`: 70.000 cặp giả lập, sinh bằng
  `scripts/generate_synthetic_benign.py`, seed 42, 25 máy và 14 ngày giả lập.
  Hash lấy từ snapshot Winbindex cục bộ; không phải log thu thập từ máy thực tế.
  DatasetId là `synthetic-benign-v1`; dữ liệu có 201 cặp dòng lệnh khác nhau.
  Đây là đầu ra tổng hợp được đặt tại đường dẫn này theo yêu cầu, không phải
  nguồn tải về hay bằng chứng của 70.000 hành vi lành tính độc lập. Script không
  huấn luyện model hoặc thay đổi catalog. Bước trích xuất đặc trưng mặc định từ
  chối dữ liệu tổng hợp; dùng `--allow-synthetic` để thực hiện thử nghiệm riêng.
- `synthetic_standalone_pairs.csv.gz`: 75.000 cặp giả lập từ
  profile `--profile templates` của `scripts/generate_standalone_synthetic_baseline.py`, DatasetId
  `synthetic-standalone-v1`, seed 42. Có 205 binary con, 8.102 dòng lệnh con khác
  nhau, 642 quan hệ cha–con, 30 máy, 55 tên người dùng và 41 dịch vụ. Thời gian
  giả lập từ 2026-10-17 đến trước 2026-11-16 UTC. Hash lấy từ binary_metadata và
  Winbindex; toàn bộ cặp qua kiểm tra hash của pipeline. Không gộp dữ liệu thực
  tế, không phải telemetry thu thập được. Đã dùng riêng để train model
  `models/synthetic_standalone.joblib`; báo cáo ở `reports/synthetic_standalone/`. Xem
  giới hạn tuân thủ đặc trưng trong README gốc trước khi sử dụng làm baseline.

`data/external/binary_metadata.json` preserves hash-associated publisher and
original-file-name metadata imported earlier. Current process-pair extraction
reads Sysmon 1 process facts and never requires event-level certificate status.
Microsoft identity is associated through the external hash catalogs.

Dataset đặc trưng Nextron được lưu ở `data/processed/train/nextron.csv.gz`;
mô hình và bộ trích xuất đặc trưng nằm trong `models/nextron.joblib` và
`models/nextron_features.joblib`. Báo cáo dự đoán nằm trong `reports/nextron/`.
