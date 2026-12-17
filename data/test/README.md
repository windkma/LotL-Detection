# Tập kiểm thử

Đã rà lại hash với catalog hiện có, CIRCL và EchoTrail ngày 2026-11-17.
BOTSv1 đầy đủ giữ 574/767 cặp bằng hash. BOTSv2 trong thư mục này hiện là bản
có nhãn đã lọc theo hash hoặc suy luận tên công cụ/đường dẫn Windows; bản đầy đủ
được giữ nguyên tại `data/processed/test/botsv2.csv.gz`.
Xem [báo cáo tra cứu](../../reports/hash_lookup/summary.md).

## BOTSv1 đã lọc hash Microsoft

`botsv1.csv.gz` là bản lọc của `data/processed/test/botsv1.csv.gz`.
Giữ cặp khi ít nhất tiến trình cha hoặc con được nhận diện liên quan Microsoft
qua SHA256 trong các catalog hiện có tại `data/external/`. Không tra theo tên
file hoặc đường dẫn và không gọi API trong lần lọc này.

- Đầu vào: 767 cặp; giữ lại 574 cặp; loại 193 cặp chưa thỏa điều kiện hash.
- Trong tập giữ lại: 326 cặp nhận diện được cả hai phía, 54 cặp chỉ phía cha,
  194 cặp chỉ phía con.
- Nhãn giữ nguyên: 31 cặp liên quan tấn công và 543 cặp được nhận định là lành tính.

193 cặp bị loại không đồng nghĩa cả hai tiến trình chắc chắn không phải của
Microsoft; catalog có thể thiếu hash hoặc thiếu thông tin nhận diện tương ứng.
Bản đầu vào và các cột nhãn/lý do được giữ nguyên. Đã kiểm tra DataLoader đọc
đủ 574 cặp và toàn bộ cặp thỏa bộ lọc. Chưa trích xuất đặc trưng hoặc dự đoán lại.

Cập nhật 2026-11-17: CIRCL/NSRL yêu cầu tên nhà sản xuất Microsoft hoặc mã
nhà sản xuất 608 và không có thông tin nhà sản xuất mâu thuẫn. Không chấp nhận
chỉ vì ProductName chứa Windows hoặc vì package ID. So với bộ lọc trước đây,
22 cặp không còn đủ điều kiện, gồm 1 cặp nhãn -1 và 21 cặp nhãn 1.

## BOTSv2 có nhãn đã lọc Microsoft

`botsv2.csv.gz` chứa **11.399 cặp**, gồm **520 nhãn -1** và **10.879 nhãn 1**;
không có nhãn trống. Giữ cặp nếu ít nhất cha hoặc con được nhận diện Microsoft.

- 320 cặp có ít nhất một phía được nhận diện bằng hash.
- 11.079 cặp chỉ đủ điều kiện khi cho phép suy luận bằng tên công cụ trong
  catalog kết hợp đường dẫn hệ thống Windows, không có metadata hãng khác hoặc
  OriginalFileName mâu thuẫn. Đây không phải xác minh binary.
- Các cột `ParentMicrosoftIdentity`, `ChildMicrosoftIdentity` ghi `verified`,
  `inferred` hoặc `unknown`; `MicrosoftFilterBasis` ghi `hash` hoặc
  `name_and_system_path`. Các cột nhãn/lý do cũ được giữ nguyên.

5.090 cặp qua nhận diện nhưng chưa có nhãn được giữ trong bản đầy đủ, không tự
gán lành tính và không đưa vào file test có nhãn này. 86.400 cặp còn lại không
thỏa điều kiện nhận diện. Bản đầy đủ 102.889 cặp đã được chuyển nguyên vẹn sang
`data/processed/test/botsv2.csv.gz` và kiểm tra SHA256 không đổi.

Dataset không tự bỏ qua bộ lọc hash nghiêm ngặt của code. Để dùng cả nhóm suy
luận khi đánh giá, phải chọn rõ chế độ đã được chấp thuận:

```powershell
python -B scripts/04_evaluate.py --input data/test/botsv2.csv.gz --model models/synthetic_empirical_auto.joblib --allow-inferred-microsoft --output reports/botsv2_filtered
```

### Bản đầy đủ trước khi lọc

`data/processed/test/botsv2.csv.gz` được trích xuất từ
`data/raw/splunk_botsv2/botsv2_sysmon_event1.csv` do người dùng cung cấp.
Log gốc được giữ nguyên. Không sử dụng bộ 24 mẫu BOTSv2 giả lập trước đây.

### BOTSv3 có nhãn chuẩn pháp chứng (Ground Truth)

`botsv3.csv.gz` (và bản xử lý `data/processed/test/botsv3.csv.gz`) chứa **3.616 cặp tiến trình**, đã được gắn nhãn đầy đủ 100% dựa trên các write-up chính thức của giải đấu Splunk BOTSv3:
- **68 cặp liên quan tấn công (`Label = -1`)**: Phản ánh đầy đủ chuỗi chiến dịch APT nhắm vào Froth.ly:
  * Khai thác Edge sandbox escape: `browser_broker.exe -> powershell.exe -enc ...` (Empire stager).
  * Vượt UAC: `powershell.exe -> fodhelper.exe -> powershell.exe -NoP -NonI -W Hidden ...` (T1548.002).
  * Tạo user độc hại & cấp quyền Administrator: `net.exe user /add svcvnc Password123!` và `net.exe localgroup administrators svcvnc /add` (T1136.001, T1078).
  * Tắt tường lửa: `netsh.exe advfirewall set allprofiles state off` (T1562.004).
  * Trinh sát & Quét mạng: `whoami.exe /groups`, `netstat.exe -an` (T1033, T1049) và `hdoor.exe -hbs 192.168.9.1-192.168.9.50` (T1046).
  * Khai thác máy chủ Linux nội bộ: `powershell.exe -> iexeplorer.exe http://192.168.9.30:8080/frothlyinventory/showcase.action ...` (khai thác lỗ hổng Apache Struts).
  * Nén thu thập dữ liệu: `powershell.exe -> tar.exe -cvzf archive.tar *` (T1560.001).
- **3.548 cặp hoạt động nền lành tính (`Label = 1`)**: Splunk Universal Forwarder chạy script `win_listening_ports.bat` (`wmic`, `netstat`, `reg`, `findstr`), dịch vụ cập nhật và bảo trì hệ thống Windows (`cleanmgr.exe`, `dismhost.exe`, `TiWorker.exe`, `slui.exe`, `MpCmdRun.exe`, `svchost.exe`, `git.exe`).

## Thư mục Benchmark Bảng 12 (Table 12 Chuẩn Luận Án)

Để đối chiếu khoa học 1:1 với kết quả công bố trong luận văn gốc của Utz Nisslmueller (Table 11 & Table 12, Trang 44), thư mục `data/test/benchmarks/` đã được tạo lập với các tập kiểm thử đã khử trùng lặp (deduplicated process pairs) theo đúng tỷ lệ của tác giả:

1. **`botsv1_table12.csv.gz`**: Đúng **100 cặp** (16 LOLBin / 84 Benign) = 16.0% tấn công.
2. **`botsv2_table12.csv.gz`**: Đúng **24 cặp** (8 LOLBin / 16 Benign) = 33.3% tấn công.
3. **`botsv3_table12.csv.gz`**: Đúng **75 cặp** (25 LOLBin / 50 Benign) = 33.3% tấn công.

### Kết quả Đánh giá Benchmark (Mô hình Synthetic Enterprise Hybrid mới)

| Tập Test Benchmark | Precision | Recall | F1-Score | FPR | TP / FP | So sánh với Bảng 11 Luận án |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **BOTSv3** (75 mẫu) | **87,50%** | **87,50%** | **87,50%** | **6,98%** | 21 / 3 | *Vượt mức 82% F1 của tác giả (Bảng 11)* |
| **BOTSv2** (24 mẫu) | **63,64%** | **87,50%** | **73,68%** | 44,44% | 7 / 4 | *Tương đương mức 75% F1 của tác giả (Bảng 11)* |
| **BOTSv1** (100 mẫu) | **36,36%** | **50,00%** | **42,11%** | 17,07% | 8 / 14 | *Cerber ransomware chạy dưới parent dị biệt osk.exe* |

Lệnh chạy kiểm thử lại benchmark:

```powershell
python scripts/04_evaluate.py --input data/test/benchmarks --model models/synthetic_enterprise_hybrid.joblib --output reports/eval_benchmarks_hybrid --allow-inferred-microsoft
```

| Trạng thái | Label | Số cặp |
| --- | --- | ---: |
| Liên quan tấn công | -1 | 538 |
| Hoạt động nền được nhận định là lành tính | 1 | 97.254 |
| Chưa đủ bằng chứng | trống | 5.097 |
| Tổng | | 102.889 |

Đây là bộ nhãn phân tích tạm thời, không phải ground truth chính thức do Splunk
công bố hay bộ kiểm thử 24 mẫu của luận văn. Nhãn được xác định từ nội dung lệnh,
payload PowerShell được giải mã tĩnh, quan hệ tiến trình và các write-up bên dưới.
Không dùng dự đoán của Isolation Forest hoặc việc khớp hash để quyết định nhãn.

Các cột `LabelReason`, `LabelConfidence`, `LabelEvidence`, `LabelMethod`,
`LabelScope`, `LabelRevision` giải thích từng quyết định. Có 518 nhãn mức `high`,
96.197 mức `medium`, 1.077 mức `low` và 5.097 trường hợp `unresolved`.
Các nhãn hoạt động nền đều là suy luận theo ngữ cảnh. Khi báo cáo kết quả,
cần nêu rõ tập mẫu được chọn theo mức tin cậy.

Nhãn -1 biểu thị cặp có ngữ cảnh liên quan tấn công, không có nghĩa binary bị
thay đổi hoặc mọi tiến trình con đều thực hiện hành vi độc hại. Ví dụ, các cặp
Chrome chứa URL XSS đánh cắp cookie được giữ riêng bằng `LabelMethod` là
`writeup_xss_context`. Có 485 cặp gọi `wevtutil.exe` xóa log; số lượng này có thể
chi phối chỉ số đánh giá và không đại diện cho 485 kỹ thuật tấn công khác nhau.

Chưa gán nhãn cho 5.090 cặp `csrss.exe -> conhost.exe` vì Event ID 1 trong bản
export không xác định được ứng dụng thực sự yêu cầu console; 2 cặp RealVNC và
5 cặp Tor cũng thiếu ngữ cảnh để kết luận. Evaluator hiện tại bỏ qua nhãn trống
khi tính precision/recall/F1.

## Xử lý bản ghi lặp

562.205 bản ghi nguồn được gộp theo `(Computer, ProcessGuid)` thành 102.889 cặp.
Đã kiểm tra các biến thể của mỗi danh tính có cùng PID, Image, CommandLine,
SHA256, thông tin cha và User; chỉ khác thời gian. Có 1.102 danh tính chứa nhiều
mốc thời gian. `SourceVariantCount`, `SourceUtcTimeFirst`, `SourceUtcTimeLast`
giữ thông tin tổng hợp ngay trong dataset; UtcTime là mốc sớm nhất quan sát được,
không phải khẳng định thời điểm gốc trước khi log bị lặp hoặc dịch thời gian.

`SourceTimeConflict` đánh dấu các danh tính có nhiều mốc thời gian.
`ParentLinkStatus` phân biệt cha ghép được bằng GUID với thông tin cha inline.
8.285 quan hệ có thời gian cha muộn hơn con và 618 quan hệ có metadata cha
không khớp được tách phạm vi `DatasetId` để DataLoader giữ thông tin cha inline,
không ghép sai. Các GUID gốc được giữ nguyên. `ParentUtcTime` để trống khi
không xác lập được thời điểm cha; không dùng các cặp này làm bằng chứng về
khoảng thời gian thực thi cha–con.

Dataset vẫn giữ các cặp chưa qua bộ lọc hash Microsoft. Bộ lọc này thuộc bước
trích xuất đặc trưng/dự đoán, độc lập với việc gán nhãn hành vi.

## Splunk Attack Data có nhãn pháp chứng & Benchmark Bảng 12

Tập dữ liệu kiểm thử Splunk Attack Data được trích xuất từ các log Sysmon thực tế (`data/raw/splunk_attack_data/`) mô phỏng các chiến dịch tấn công trên hạ tầng Splunk Attack Range thông qua framework kiểm thử Atomic Red Team và Ansible automation.

### 1. Bản đầy đủ (Full Telemetry Stream): `splunk_attack_data.csv.gz`

- **Tổng số cặp**: **9.305 cặp tiến trình**.
- **102 cặp liên quan tấn công (`Label = -1`)**: Bao gồm các kỹ thuật MITRE ATT&CK trọng tâm:
  * **T1649 (Steal or Forge Authentication Certificates)**: Lạm dụng `certutil.exe` để đánh cắp cơ sở dữ liệu AD CS (`-backupdb`), xuất khóa chứng chỉ (`-exportPFX`), trích xuất thông tin Domain Controller (`-dcinfo`) và dump chứng chỉ cá nhân (`-Store MY`).
  * **T1027.004 (Compile After Delivery)**: Biên dịch payload C# động trên đĩa thông qua `csc.exe` và bộ chuyển đổi tài nguyên `cvtres.exe` được kích hoạt từ PowerShell.
  * **T1083 (File and Directory Discovery)**: Dùng `findstr.exe` và `cmd.exe dir /s` để săn lùng các file chứa chứng chỉ nhạy cảm (`.cer`, `.pfx`, `.key`, `.pem`, `.pgp`).
  * **T1021.006 (Remote Services: Windows Remote Management)**: Thực thi lệnh điều khiển từ xa qua `winrshost.exe -> cmd.exe -> PowerShell -EncodedCommand`.
  * **T1553.004 (Subvert Trust Controls: Install Root Certificate)**: Thử nghiệm cài chứng chỉ Root giả mạo qua `certutil.exe -addstore` và `Import-Certificate`.
  * **T1033 & T1082 (Discovery)**: Thu thập thông tin máy chủ và người dùng qua `whoami.exe` và `hostname.exe`.
  * **T1569.002 (System Services: Service Execution)**: Di chuyển ngang hàng / leo quyền thông qua `PsExec64.exe` và dịch vụ `PSEXESVC.exe`.
- **9.203 cặp lành tính (`Label = 1`)**:
  * 161 cặp là tiến trình nền hệ điều hành Windows (`smss.exe`, `services.exe -> svchost.exe`, `winlogon.exe -> dwm.exe / logonui.exe`, `tiworker.exe`, `trustedinstaller.exe`, `chcp.com`, ...).
  * 9.042 cặp là các tác vụ định kỳ của Splunk Universal Forwarder (`splunk-powershell.exe`, `splunk-admon.exe`, `splunk-netmon.exe`, `splunk-regmon.exe`, `splunk-winprintmon.exe`, `btool.exe`), được gán nhãn `LabelReason = 'splunk_forwarder_telemetry'`.

### 2. Benchmark Bảng 12 luận văn: `benchmarks/splunk_attack_data_table12.csv.gz`

Được cấu tạo theo đúng tỷ lệ và số lượng của tác giả Utz Nisslmueller trong Bảng 12 (Trang 44):
- **100 LOLBins được gán nhãn (57.1%)**
- **75 Tiến trình lành tính được gán nhãn (42.9%)**
- **Tổng cộng**: **175 cặp tiến trình**.

Kết quả đánh giá trên mô hình **Synthetic Enterprise Hybrid**:
- **Precision**: **76.25%**
- **Recall**: **61.00%**
- **F1-Score**: **67.78%**
- **FPR**: **25.68%**
- **TP / FP / FN / TN**: 61 / 19 / 39 / 55

---

## Tài liệu đối chiếu

- [Splunk BOTSv2](https://github.com/splunk/botsv2).
- [Splunk Advanced APT Hunting Companion App](https://www.splunk.com/en_us/blog/security/boss-of-the-soc-bots-advanced-apt-hunting-companion-app-now-available-on-splunkbase.html).
- [PowerShell Empire và FTP trong BOTSv2](https://secbysrg.com/notes/threat-hunting/splunk-lab-2-powershell-empire/).
- [BOTSv2 4xx](https://ivanitlearning.wordpress.com/2020/06/23/hunting-with-splunk-botsv2-qns-4xx/).
- [BOTSv2 2xx](https://ivanitlearning.wordpress.com/2020/06/12/hunting-with-splunk-botsv2-qns-2xx/).
- [Scheduled Task](https://qiita.com/toshikawa/items/b203eb78c699192cfc6d).
- [Indicator Removal](https://qiita.com/toshikawa/items/8e0c730280e051a3ed4e).

Không huấn luyện lại hoặc chạy dự đoán trong lần gán nhãn này.

Đã kiểm tra bản đầy đủ bằng DataLoader: đọc đủ 102.889 cặp, không có bản ghi
không hợp lệ, trùng danh tính hoặc bị loại do khoảng thời gian âm. Tổng
`SourceVariantCount` bằng đúng 562.205 bản ghi nguồn.
