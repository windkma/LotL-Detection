"""Stream raw logs through temporary SQLite parent-child joins.

Module này chịu trách nhiệm:
1. Đọc luồng (streaming) các tệp nhật ký (log) thô dung lượng lớn mà không làm tràn RAM.
2. Lưu tạm các sự kiện tiến trình vào cơ sở dữ liệu SQLite cục bộ và đánh chỉ mục (index).
3. Ghép cặp tiến trình Cha - Con (Parent - Child) theo ProcessGuid hoặc PID + Timestamp.
4. Xuất kết quả các cặp tiến trình ra tệp CSV/GZ chuẩn hóa.
"""
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory

from .data_loader import DataLoader, ProcessPair, normalize_event, text
from .dataset import write_pairs
from .log_reader import read_records


def input_files(inputs, output):
    """Tìm và lọc danh sách các tệp log đầu vào hợp lệ từ danh sách đường dẫn/thư mục.

    - Hỗ trợ các định dạng: .xml, .json, .jsonl, .ndjson, .csv, .evtx, .gz, .zip, .log.
    - Tự động đệ quy duyệt qua các thư mục con nếu đầu vào là thư mục.
    - Loại bỏ tệp trùng lặp và tệp trùng với đường dẫn xuất dữ liệu (output).
    """
    files = []
    supported = DataLoader.SUPPORTED | {".zip", ".log"}
    for path in inputs:
        if not path.exists():
            raise FileNotFoundError(path)
        candidates = sorted(path.rglob("*")) if path.is_dir() else [path]
        for candidate in candidates:
            if candidate.is_file() and candidate.suffix.lower() in supported and candidate.resolve() != output.resolve():
                files.append(candidate.resolve())
    return list(dict.fromkeys(files))


def iter_pairs(files):
    """Đọc luồng các tệp log và ghép cặp tiến trình Cha - Con (ProcessPair) bằng SQLite tạm.

    Thuật toán & Quy trình xử lý:
    1. Tạo cơ sở dữ liệu SQLite tạm thời trên ổ đĩa để tránh tràn RAM (OOM) khi xử lý hàng triệu dòng log:
       - Bảng `events` lưu thông tin tiến trình đã chuẩn hóa dưới dạng JSON payload.
       - Tạo 2 chỉ mục quan trọng:
         + `guid_lookup (dataset, host, guid)`: Ghép cặp cực nhanh cho Sysmon Event 1 (chính xác tuyệt đối).
         + `pid_lookup (dataset, host, pid, created)`: Ghép cặp cho Security Event 4688 theo PID và mốc thời gian.
    2. Duyệt qua từng bản ghi log (Pass 1 - Thu thập & Lưu kho):
       - Lọc chỉ giữ lại sự kiện tạo tiến trình: Sysmon Event 1 hoặc Windows Security Event 4688.
       - Chuẩn hóa trường dữ liệu qua `normalize_event` (bỏ qua bản ghi thiếu Image hoặc CommandLine).
       - Khử trùng lặp (Dedup) dựa trên khóa danh tính tiến trình `identity = [dataset_id, computer, execution]`.
       - Phát hiện và báo lỗi nếu cùng một identity mà nội dung dòng lệnh/thời gian bị xung đột.
    3. Ghép cặp Cha - Con (Pass 2 - Truy vấn nối bảng):
       - Duyệt từng tiến trình con theo lô 100.000 dòng để tiết kiệm bộ nhớ:
         + Trường hợp 1: Nếu có `parent_process_guid`, truy vấn chính xác tiến trình cha theo GUID.
         + Trường hợp 2: Nếu chỉ có `parent_process_id` (Event 4688), truy vấn tiến trình cha có cùng PID
           được tạo ra gần nhất trước thời điểm tiến trình con khởi tạo (`created <= child.utc_time ORDER BY created DESC`).
         + Trường hợp 3: Nếu không tìm thấy sự kiện tạo tiến trình cha riêng biệt trong log, sử dụng thông tin cha
           được ghi kèm ngay trong sự kiện của con (`inline_parent`).
       - Loại bỏ các cặp không hợp lệ (ví dụ: tiến trình cha khởi tạo sau tiến trình con, time_diff < 0).
       - Trả về đối tượng `ProcessPair` qua cơ chế generator `yield`.
    """
    with TemporaryDirectory(prefix="lotl-pairs-") as folder:
        connection = sqlite3.connect(Path(folder) / "events.sqlite")
        try:
            # Tạo bảng lưu trữ tạm và chỉ mục truy vấn
            connection.execute("CREATE TABLE events (identity TEXT PRIMARY KEY, dataset TEXT, host TEXT, guid TEXT, pid TEXT, created TEXT, payload TEXT)")
            connection.execute("CREATE INDEX guid_lookup ON events(dataset,host,guid)")
            connection.execute("CREATE INDEX pid_lookup ON events(dataset,host,pid,created)")
            count = 0
            loader = DataLoader()
            # Pass 1: Đọc tất cả các tệp log và nạp vào SQLite
            for path in files:
                for number, record in enumerate(read_records(path), 1):
                    for raw in loader._json_records(record):
                        # Kiểm tra nhanh Event ID trước khi xử lý sâu
                        event_id = text(raw.get("EventID", raw.get("EventCode", "")))
                        if event_id and event_id not in {"1", "4688"}:
                            continue
                        fields = normalize_event(raw)
                        event_id = text(fields.get("eventid", fields.get("eventcode", "")))
                        provider = text(fields.get("sourcename", fields.get("providername", ""))).lower()
                        if event_id not in {"1", "4688"}:
                            continue
                        if event_id == "1" and provider and "sysmon" not in provider:
                            continue
                        fields["datasetid"] = text(fields.get("datasetid")) or str(path.parent)
                        process = DataLoader._process(fields, str(path))
                        if not process.image or not process.command_line:
                            continue
                        # Xác định danh tính duy nhất (identity) của tiến trình để chống ghi trùng
                        execution = process.process_guid or (process.process_id, str(process.utc_time))
                        if not process.process_guid and not process.process_id:
                            execution = (str(path), number)
                        identity = json.dumps([process.dataset_id, process.computer, execution])
                        payload = json.dumps(fields)
                        try:
                            connection.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)", (
                                identity, process.dataset_id, process.computer, process.process_guid, process.process_id,
                                process.utc_time.isoformat() if process.utc_time else "", payload))
                        except sqlite3.IntegrityError:
                            # Đã tồn tại identity này trong DB: kiểm tra xem có xung đột dữ liệu thực tế không
                            previous = json.loads(connection.execute("SELECT payload FROM events WHERE identity=?", (identity,)).fetchone()[0])
                            if any(previous.get(key) != fields.get(key) for key in ("image", "commandline", "utctime", "parentprocessguid", "parentprocessid")):
                                raise ValueError(f"Conflicting process identity in {path} at record {number}")
                            continue
                        count += 1
                        if count % 100000 == 0:
                            connection.commit()
                print(f"Read {path.name}", flush=True)
            connection.commit()

            # Pass 2: Đọc lại toàn bộ sự kiện con và truy vấn tìm tiến trình cha tương ứng
            cursor = connection.execute("SELECT identity,payload FROM events ORDER BY rowid")
            while batch := cursor.fetchmany(100000):
                for identity, payload in batch:
                    fields = json.loads(payload)
                    child = DataLoader._process(fields, "raw")
                    parent_data = None
                    # Bước 2.1: Ghép cặp ưu tiên bằng ProcessGuid (Sysmon)
                    if child.parent_process_guid:
                        parent_data = connection.execute(
                            "SELECT payload FROM events WHERE dataset=? AND host=? AND guid=? AND identity!=? LIMIT 1",
                            (child.dataset_id, child.computer, child.parent_process_guid, identity)).fetchone()
                    # Bước 2.2: Ghép cặp fallback bằng PID + Timestamp (Windows Security 4688)
                    elif child.parent_process_id and child.utc_time:
                        parent_data = connection.execute(
                            "SELECT payload FROM events WHERE dataset=? AND host=? AND pid=? AND created<=? AND created!='' AND identity!=? ORDER BY created DESC LIMIT 1",
                            (child.dataset_id, child.computer, child.parent_process_id, child.utc_time.isoformat(), identity)).fetchone()
                    # Bước 2.3: Nếu không có bản ghi cha riêng, lấy thông tin cha inline được nhúng trong sự kiện con
                    parent = DataLoader._process(json.loads(parent_data[0]), "raw") if parent_data else DataLoader._process(fields, "raw", "Parent")
                    if not parent.image or not parent.command_line:
                        continue
                    pair = ProcessPair(parent, child, inline_parent=parent_data is None)
                    # Loại bỏ các cặp lỗi thời gian (tiến trình cha lại sinh sau tiến trình con)
                    if pair.time_diff is None or pair.time_diff >= 0:
                        yield pair
        finally:
            connection.close()


def extract_pairs(inputs, output: Path):
    """Trích xuất các cặp tiến trình từ danh sách log đầu vào và ghi ra file đích."""
    if any(path.is_file() and path.resolve() == output.resolve() for path in inputs):
        raise ValueError("Input and output must be different files")
    files = input_files(inputs, output)
    if not files:
        raise ValueError("No supported raw log files found")
    return write_pairs(iter_pairs(files), output)
