"""Stream process records from raw log files and archives.

Module này cung cấp cơ chế đọc dữ liệu streaming cho nhiều định dạng log khác nhau:
- JSON Lines (mỗi dòng một JSON)
- JSON Array lớn (dùng ijson đọc từng item qua stream, tránh đọc cả file gigabyte vào RAM)
- Tệp nén ZIP, GZ (đọc trực tiếp từ stream giải nén trong bộ nhớ)
- Tệp XML sự kiện Windows
- Tệp nhật ký nhị phân Windows Event Log (.evtx) qua python-evtx
"""
from __future__ import annotations

import io
import gzip
import json
import zipfile
from pathlib import Path
from typing import Iterator

from defusedxml import ElementTree as ET

from .data_loader import DataLoader, text

def _iter_xml_events(stream, first_chunk: str = "", *, raise_on_truncated: bool = False, path: Path | None = None):
    """Stream complete Windows `<Event>...</Event>` XML blocks from a text stream."""
    buffer = first_chunk
    for line in stream:
        buffer += line
        while "</Event>" in buffer:
            event, buffer = buffer.split("</Event>", 1)
            yield DataLoader._xml_record(ET.fromstring(event + "</Event>"))
    if buffer.strip():
        if raise_on_truncated:
            raise ValueError(f"Truncated XML event in {path}")
        yield DataLoader._xml_record(ET.fromstring(buffer))


def json_records(stream):
    """Phát hiện và phân tích luồng log thành các dictionary sự kiện độc lập.

    Cơ chế nhận diện:
    1. Nếu bắt đầu bằng `[`: Là mảng JSON lớn -> dùng thư viện `ijson` để stream từng `item`
       mà không cần nạp toàn bộ mảng JSON vào bộ nhớ RAM.
    2. Nếu bắt đầu bằng `<`: Là chuỗi XML sự kiện -> ghép buffer dòng và tách từng thẻ `</Event>`.
    3. Nếu là dòng JSON chuẩn: Đọc từng dòng (JSON Lines) hoặc nạp JSON thông thường.
    """
    position = stream.tell()
    head = stream.read(4096)
    stream.seek(position)
    if head.lstrip().startswith("["):
        import ijson
        binary = stream.buffer if hasattr(stream, "buffer") else io.BytesIO(stream.read().encode("utf-8"))
        yield from ijson.items(binary, "item", use_float=True)
        return
    first = stream.readline()
    if not first:
        return
    if first.lstrip().startswith("<"):
        yield from _iter_xml_events(stream, first_chunk=first)
        return
    if not first.strip():
        yield from json_records(stream)
        return
    try:
        record = json.loads(first)
    except ValueError:
        stream.seek(position)
        content = json.load(stream)
        yield from content if isinstance(content, list) else [content]
        return
    yield from record if isinstance(record, list) else [record]
    for line in stream:
        if line.strip():
            yield json.loads(line)

def read_records(path: Path) -> Iterator[dict]:
    """Đọc các bản ghi sự kiện từ file hoặc tệp nén mà không thực thi mã độc và không giải nén ra đĩa."""
    suffix = path.suffix.lower()
    if suffix in {".csv", ".xml"} or path.name.lower().endswith(".csv.gz"):
        yield from DataLoader()._read(path)
    elif suffix == ".evtx":
        from Evtx.Evtx import Evtx
        with Evtx(str(path)) as log:
            for record in log.records():
                yield DataLoader._xml_record(ET.fromstring(record.xml()))
    elif suffix == ".zip":
        with zipfile.ZipFile(path) as archive:
            for member in archive.infolist():
                if Path(member.filename).suffix.lower() not in {".json", ".jsonl", ".log"}:
                    continue
                with archive.open(member) as binary, io.TextIOWrapper(binary, encoding="utf-8-sig") as stream:
                    yield from json_records(stream)
    elif suffix == ".gz":
        with gzip.open(path, "rt", encoding="utf-8-sig") as stream:
            for record in json_records(stream):
                # Splunk JSON wrappers contain the actual XML/JSON event in _raw.
                event = record.get("result", record) if isinstance(record, dict) else {}
                event_id = text(event.get("EventID", event.get("EventCode", ""))) if isinstance(event, dict) else ""
                if event_id and event_id not in {"1", "4688"}:
                    continue
                yield from DataLoader()._json_records(record)
    else:
        with path.open(encoding="utf-8-sig") as stream:
            start = stream.tell()
            first = stream.readline()
            stream.seek(start)
            if first.lstrip().startswith("<"):
                yield from _iter_xml_events(stream, raise_on_truncated=True, path=path)
                return
            yield from json_records(stream)

