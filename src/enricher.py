"""Training-only corpus statistics, reference metadata, and path embeddings.

All fitted state is frozen at prediction time. Hash-based file identity enrichment
uses exact SHA256 matches; executable names and PE CompanyName are not a trust
source. Reference imports are passive and never launch downloaded executables.
"""

from __future__ import annotations

import json
import gzip
import ntpath
import re
import tempfile
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
from typing import Any, Iterable

import numpy as np

from .data_loader import ProcessPair, ProcessRecord, key, text
from .knowledge_base import record_info, update_cache, microsoft_publisher
from .echotrail import record_info as echotrail_info, update_cache as update_echotrail


def split_command_line(command: str) -> list[str]:
    """Phân tách chuỗi dòng lệnh Windows thành các token theo chuẩn Win32 API (CommandLineToArgvW).

    Tại sao cần hàm này thay vì dùng shlex.split() của Python chuẩn?
    - `shlex.split()` tuân theo quy tắc POSIX (Linux/Unix), sẽ tự động nuốt mất dấu gạch chéo ngược `\`
      trong đường dẫn tệp Windows (ví dụ: `C:\\Windows\\System32` bị biến thành `C:WindowsSystem32`).
    - Quy tắc trích dẫn và escape của Windows CRT:
      + Dãy gồm 2n dấu `\` đứng trước dấu `"`: tạo ra n dấu `\` và dấu `"` đóng vai trò đóng/mở khối nháy kép.
      + Dãy gồm 2n + 1 dấu `\` đứng trước dấu `"`: tạo ra n dấu `\` và 1 ký tự dấu nháy kép thuần túy (`"`).
      + Hai dấu nháy kép liên tiếp `""` trong một chuỗi đang được trích dẫn: tạo ra một dấu nháy kép `"` thuần túy.
    """
    tokens: list[str] = []
    index, length = 0, len(command)
    while index < length:
        while index < length and command[index].isspace():
            index += 1
        if index == length:
            break
        token: list[str] = []
        quoted = False
        while index < length:
            char = command[index]
            if char.isspace() and not quoted:
                break
            if char == "\\":
                start = index
                while index < length and command[index] == "\\":
                    index += 1
                count = index - start
                if index < length and command[index] == '"':
                    token.extend("\\" * (count // 2))
                    if count % 2:
                        token.append('"')
                        index += 1
                    else:
                        quoted = not quoted
                        index += 1
                else:
                    token.extend("\\" * count)
                continue
            if char == '"':
                if quoted and index + 1 < length and command[index + 1] == '"':
                    token.append('"')
                    index += 2
                    continue
                quoted = not quoted
            else:
                token.append(char)
            index += 1
        tokens.append("".join(token))
    return tokens


def normalize_argument(argument: str) -> str:
    """Chuẩn hóa tên tham số/switch về chữ thường và cắt bỏ giá trị gán đính kèm (: hoặc =).
    Ví dụ: `/out:C:\\test.txt` -> `/out`, `-EncodedCommand=xyz` -> `-encodedcommand`.
    """
    return re.split(r"[:=]", argument.lower(), maxsplit=1)[0]


def arguments(command: str) -> set[str]:
    """Trích xuất tập hợp các tham số switch độc nhất (/switch, -switch, --switch).
    Loại trừ đường dẫn chia sẻ mạng UNC (bắt đầu bằng // hoặc \\) để không nhận nhầm thành switch.
    """
    return {normalize_argument(token) for token in split_command_line(command)[1:]
            if re.match(r"^(?:/(?!/)|--?)[a-zA-Z?][a-zA-Z0-9_?-]*(?::|=|$)", token)}


def character_counts(command: str) -> np.ndarray:
    """Đếm số lượng ký tự trong chuỗi câu lệnh theo 5 nhóm phân loại:
    [0: Chữ hoa, 1: Chữ thường, 2: Chữ số, 3: Khoảng trắng, 4: Ký tự đặc biệt].
    Phục vụ cho kiểm định Chi-Square goodness-of-fit trong đặc trưng F7.
    """
    counts = np.zeros(5, dtype=np.float64)
    for char in command:
        index = 0 if char.isupper() else 1 if char.islower() else 2 if char.isdigit() else 3 if char.isspace() else 4
        counts[index] += 1
    return counts


class ReferenceDatabase:
    """Load command documentation and exact-hash file identity catalogs."""

    def __init__(self, directory: str | Path | None = None) -> None:
        self.documentation: dict[str, set[str]] = {}
        self.suspicious_extensions: set[str] = set()
        self.lots_domains: set[str] = set()
        self.binary_metadata: dict[str, dict[str, Any]] = {}
        self.winbindex: dict[str, dict[str, Any]] = {}
        self.hashlookup: dict[str, dict[str, Any]] = {}
        self.echotrail: dict[str, dict[str, Any]] = {}
        self.directory = str(directory) if directory is not None else ""
        if directory is not None:
            self.load(Path(directory))

    def load(self, directory: Path) -> None:
        """Read available files; missing optional catalogs remain explicitly empty."""
        if not directory.is_dir():
            raise FileNotFoundError(directory)
        docs = directory / "documentation.json"
        if docs.exists():
            for binary, entry in json.loads(docs.read_text(encoding="utf-8")).items():
                self.documentation[binary.lower()] = {normalize_argument(a) for a in entry["arguments"]}
        extensions = directory / "filesec_extensions.json"
        if extensions.exists():
            content = json.loads(extensions.read_text(encoding="utf-8"))
            self.suspicious_extensions = {"." + e.lower().lstrip(".") for e in (content["extensions"] if isinstance(content, dict) else content)}
        lots = directory / "lots_domains.json"
        if lots.exists():
            content = json.loads(lots.read_text(encoding="utf-8"))
            self.lots_domains = {d.lower().lstrip("*.").rstrip(".") for d in (content.get("list", content.get("domains", [])) if isinstance(content, dict) else content)}
        upstream = directory / "xcyclopedia.json"
        if upstream.exists():
            self.import_xcyclopedia(json.loads(upstream.read_text(encoding="utf-8-sig")))
        metadata = directory / "binary_metadata.json"
        if metadata.exists():
            self.binary_metadata.update({digest.lower(): entry for digest, entry in json.loads(metadata.read_text(encoding="utf-8")).items() if re.fullmatch(r"[0-9a-fA-F]{64}", digest)})
        windows_index = directory / "winbindex.json.gz"
        if windows_index.exists():
            with gzip.open(windows_index, "rt", encoding="utf-8") as stream:
                self.winbindex = json.load(stream)
        hash_cache = directory / "hashlookup.json"
        if hash_cache.exists():
            self._import_hashlookup(json.loads(hash_cache.read_text(encoding="utf-8")))
        echo_cache = directory / "echotrail.json"
        if echo_cache.exists():
            self._import_echotrail(json.loads(echo_cache.read_text(encoding="utf-8")))

    def _import_echotrail(self, cache):
        self.echotrail = {}
        for digest, record in cache.items():
            if record is not None:
                echotrail_info(digest, record)
                self.echotrail[digest] = record

    def _import_hashlookup(self, cache):
        """Apply the same manufacturer rules to cached and newly fetched replies."""
        for digest, record in cache.items():
            if record is not None:
                if not re.fullmatch(r"[0-9a-f]{64}", digest) or str(record.get("SHA-256", "")).lower() != digest:
                    raise ValueError("Invalid SHA256 in CIRCL hashlookup cache")
                self.hashlookup[digest] = record_info(record)

    def resolve_hashes(self, pairs: Iterable[ProcessPair]) -> None:
        """Check all local sources first, then cache API replies for unknown hashes."""
        hashes = {process.sha256 for pair in pairs for process in (pair.parent, pair.child) if process.sha256}
        self.resolve_digests(hashes)

    def resolve_digests(self, hashes, *, echotrail_limit=50):
        """CIRCL fills local misses; EchoTrail may add missing publisher evidence."""
        if not hasattr(self, "hashlookup"):
            self.hashlookup = {}
        hashes = set(hashes)
        if not hashes:
            return
        missing = {digest for digest in hashes if self.lookup_hash(digest) is None}
        print(f"Hash lookup: {len(hashes)} unique hashes, {len(hashes) - len(missing)} local matches", flush=True)
        if not self.directory:
            raise ValueError("A reference directory is required to save API results")
        if missing:
            cache = update_cache(missing, Path(self.directory) / "hashlookup.json")
            self._import_hashlookup(cache)
        unresolved = {digest for digest in hashes if self.needs_echotrail(digest)}
        if unresolved:
            cache = update_echotrail(unresolved, Path(self.directory) / "echotrail.json", echotrail_limit)
            self._import_echotrail(cache)

    def needs_echotrail(self, digest):
        """Query unknown identity, not files already attributed to another vendor."""
        if self.enrich_process(ProcessRecord(sha256=digest)).is_microsoft_binary:
            return False
        publisher = self.binary_metadata.get(digest, {}).get("publisher")
        known = getattr(self, "hashlookup", {}).get(digest)
        other_manufacturer = known is not None and record_info(known)["microsoft_package_manufacturer"] is False
        return not publisher and not other_manufacturer

    def lookup_hash(self, digest: str) -> dict[str, Any] | None:
        """Look up an exact SHA256 without equating a Windows index hit to trust."""
        digest = digest.strip().lower()
        binary = self.binary_metadata.get(digest)
        windows = getattr(self, "winbindex", {}).get(digest)
        known_file = getattr(self, "hashlookup", {}).get(digest)
        echo = getattr(self, "echotrail", {}).get(digest)
        if binary is None and windows is None and known_file is None and echo is None:
            return None
        return {"sha256": digest, "binary": binary, "winbindex": windows, "hashlookup": known_file, "echotrail": echo}

    def import_xcyclopedia(self, content: Any) -> None:
        """Import upstream FileName/StdOut/Signature fields, preserving unknowns."""
        records = content if isinstance(content, list) else list(content.values())
        for raw in records:
            if not isinstance(raw, dict):
                continue
            fields = {key(name): value for name, value in raw.items()}
            name = ntpath.basename(text(fields.get("filename", fields.get("name", "")))).lower()
            help_text = "\n".join(text(fields.get(k)) for k in ("stdout", "stderr", "standardoutput", "standarderror", "runtimestdout", "runtimestderr", "output"))
            if name and help_text:
                found = {normalize_argument(s) for s in re.findall(r"(?<![\w:/])(?:/(?!/)|--?)[a-zA-Z?][a-zA-Z0-9_?-]*", help_text)}
                self.documentation.setdefault(name, set()).update(found)
            digest = text(fields.get("sha256", fields.get("hashsha256", ""))).lower()
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                continue
            # Read publisher identity from the upstream catalog; do not validate certificates.
            details = fields.get("signature", {})
            details = {key(k): v for k, v in details.items()} if isinstance(details, dict) else {}
            publisher = text(details.get("subject", fields.get("signaturesubject", "")))
            certificate = details.get("signercertificate", {})
            if isinstance(certificate, dict):
                publisher = publisher or text(certificate.get("Subject"))
            self.binary_metadata[digest] = {"publisher": publisher,
                "original_file_name": text(fields.get("originalfilename", fields.get("metaoriginalfilename", "")))}

    def enrich_process(self, process: ProcessRecord) -> ProcessRecord:
        """Associate a process with Microsoft only through an exact catalog hash."""
        binary = self.binary_metadata.get(process.sha256, {})
        windows = getattr(self, "winbindex", {}).get(process.sha256)
        known_file = getattr(self, "hashlookup", {}).get(process.sha256)
        if known_file is not None:
            # Recheck facts from older joblib snapshots; never trust saved policy flags.
            known_file = record_info(known_file)
        echo_record = getattr(self, "echotrail", {}).get(process.sha256)
        echo = echotrail_info(process.sha256, echo_record) if echo_record is not None else None
        microsoft = (microsoft_publisher(binary.get("publisher")) or windows is not None
                     or (known_file or {}).get("microsoft_package_manufacturer") is True
                     or (echo or {}).get("microsoft") is True)
        return replace(process,
                       is_microsoft_binary=microsoft,
                       original_file_name=process.original_file_name or text(binary.get("original_file_name")),
                       metadata={**process.metadata, "winbindex": windows, "hashlookup": known_file, "echotrail": echo})

    def enrich(self, pairs: Iterable[ProcessPair]) -> list[ProcessPair]:
        return [replace(pair, parent=self.enrich_process(pair.parent), child=self.enrich_process(pair.child)) for pair in pairs]

    def infer_microsoft(self, pairs: Iterable[ProcessPair]) -> list[ProcessPair]:
        """Explicit experiment: catalog executable name plus protected Windows path.

        Never writes inferred identity into hash catalogs or the verified flag.
        Labels and hash-only F26 are unchanged. Names/paths can still be spoofed.
        """
        names = {str(name).lower() for entry in self.winbindex.values() for name in entry.get('filenames', [])}
        names.update(ntpath.basename(entry.get('original_file_name', '')).lower()
                     for entry in self.binary_metadata.values() if microsoft_publisher(entry.get('publisher')))
        roots = ('c:\\windows\\system32\\', 'c:\\windows\\syswow64\\',
                 'c:\\windows\\winsxs\\', 'c:\\windows\\microsoft.net\\', 'c:\\windows\\servicing\\')

        def infer(process):
            if process.is_microsoft_binary:
                return replace(process, metadata={**process.metadata, 'microsoft_identity_status': 'verified'})
            path = ntpath.normpath(process.image).lower()
            protected = path.startswith(roots) or path in {'c:\\windows\\explorer.exe', 'c:\\windows\\splwow64.exe'}
            original = ntpath.basename(process.original_file_name).lower()
            compatible = not original or original == process.binary_name
            other_vendor = not self.needs_echotrail(process.sha256)
            inferred = protected and process.binary_name in names and compatible and not other_vendor
            return replace(process, metadata={**process.metadata, 'microsoft_identity_status': 'inferred' if inferred else 'unknown'})

        return [replace(pair, parent=infer(pair.parent), child=infer(pair.child), allow_inferred_microsoft=True)
                for pair in self.enrich(pairs)]

class CorpusEnricher:
    """Học và trích xuất các thống kê phân phối từ ngữ liệu dòng lệnh tập huấn luyện (Corpus Statistics).

    Bao gồm:
    - Đếm số lần thực thi của từng binary (`execution_counts`).
    - Thống kê tần suất xuất hiện của từng switch theo từng binary (`argument_frequency`).
    - Tỷ lệ ký tự trung bình trên toàn bộ tập train (`character_ratios`) làm phân phối kỳ vọng cho kiểm định Chi-Square.
    - Phát hiện tham số hiếm (`argument_is_rare`): tham số có tần suất xuất hiện dưới 1% tổng số lần thực thi của binary đó.
    """

    def __init__(self) -> None:
        self.argument_frequency: dict[str, Counter[str]] = {}
        self.execution_counts: Counter[str] = Counter()
        self.character_ratios = np.full(5, 0.2, dtype=np.float64)
        self.fitted = False

    @staticmethod
    def unique_processes(pairs: Iterable[ProcessPair]) -> list[ProcessRecord]:
        """Trích xuất danh sách các tiến trình độc nhất (tránh đếm trùng tiến trình cha dùng chung)."""
        seen: set[tuple[Any, ...]] = set()
        result: list[ProcessRecord] = []
        for pair in pairs:
            for process in (pair.parent, pair.child):
                identity = (process.dataset_id, process.computer, process.process_guid) if process.process_guid else ("inline", id(process))
                if identity not in seen:
                    seen.add(identity)
                    result.append(process)
        return result

    def fit(self, pairs: Iterable[ProcessPair]) -> CorpusEnricher:
        """Học các thống kê ngữ liệu từ tập các cặp tiến trình huấn luyện."""
        pairs = list(pairs)
        if not pairs:
            raise ValueError("Cannot enrich an empty training corpus")
        self.argument_frequency = defaultdict(Counter)
        self.execution_counts = Counter()
        ratios: list[np.ndarray] = []
        for process in self.unique_processes(pairs):
            if not process.command_line:
                continue
            binary = process.binary_name
            self.execution_counts[binary] += 1
            self.argument_frequency[binary].update(arguments(process.command_line))
            counts = character_counts(process.command_line)
            ratios.append(counts / counts.sum())
        self.argument_frequency = dict(self.argument_frequency)
        if not ratios:
            raise ValueError("Training corpus contains no command lines")
        # Phân phối xác suất ký tự nền tảng (trung bình các tỷ lệ ký tự)
        self.character_ratios = np.mean(ratios, axis=0)
        self.fitted = True
        return self

    def argument_is_rare(self, binary: str, argument: str) -> bool:
        """Kiểm tra xem tham số dòng lệnh có phải là tham số hiếm gặp hay không (< 1% số lần gọi)."""
        if not self.fitted:
            raise RuntimeError("CorpusEnricher must be fitted first")
        total = self.execution_counts[binary.lower()]
        # Tham số chưa từng thấy trong lịch sử hoặc tần suất dưới 1% được coi là hiếm gặp
        return total == 0 or self.argument_frequency.get(binary.lower(), {}).get(argument, 0) / total < 0.01


class ImageEmbedder:
    """Mô hình nhúng đường dẫn tệp thực thi (Image Path Embedding) sử dụng FastText Skipgram 1 chiều (dim=1).

    Đặc điểm kỹ thuật:
    - Sử dụng mô hình FastText với subword n-gram (minn=2, maxn=6): Giúp tính toán được vector ngay cả khi
      gặp đường dẫn mới chưa từng xuất hiện trong tập train (Out-Of-Vocabulary / OOV).
    - Ngữ cảnh đồng xuất hiện (Co-occurrence Context): Mỗi dòng huấn luyện là một cặp `parent_image child_image`,
      giúp mô hình học mối liên hệ thực thi giữa cha và con.
    - Nhúng nhị phân (Binary state): File nhị phân C++ của FastText được tuần tự hóa thành mảng byte thô trong
      `__getstate__` để khi lưu `joblib.dump()`, mô hình được bảo toàn 100% mà không bị retrain.
    """

    def __init__(self) -> None:
        self.model: Any = None

    @staticmethod
    def normalize(image: str) -> str:
        """Chuẩn hóa đường dẫn: thay khoảng trắng bằng %20, chuẩn hóa slash Windows và đưa về chữ thường."""
        return re.sub(r"\s", "%20", ntpath.normpath(image).lower()) if image else ""

    def fit(self, pairs: Iterable[ProcessPair]) -> ImageEmbedder:
        """Huấn luyện mô hình FastText Unsupervised Skipgram từ các cặp đường dẫn ảnh."""
        try:
            import fasttext
        except ImportError as exc:
            raise RuntimeError("Install fasttext-wheel; F19/F20 require a trained fastText model") from exc
        pairs = list(pairs)
        paths = [self.normalize(p.image) for p in CorpusEnricher.unique_processes(pairs) if p.image]
        if not paths:
            raise ValueError("No process images available for fastText training")
        with tempfile.TemporaryDirectory(prefix="lolbin-fasttext-") as folder:
            corpus = Path(folder) / "images.txt"
            # Ghép đường dẫn cha và con trên cùng 1 dòng để tạo ngữ cảnh đồng xuất hiện
            lines = [self.normalize(pair.parent.image) + " " + self.normalize(pair.child.image) for pair in pairs]
            corpus.write_text("\n".join(lines) + "\n", encoding="utf-8")
            self.model = fasttext.train_unsupervised(str(corpus), model="skipgram", dim=1, minCount=1,
                                                     minn=2, maxn=6, bucket=50000, epoch=30,
                                                     thread=1, ws=3, loss="hs", verbose=0)
        return self

    def transform(self, image: str) -> float:
        """Chuyển đổi đường dẫn tệp thực thi thành một giá trị số thực float duy nhất (F19/F20)."""
        if self.model is None:
            raise RuntimeError("ImageEmbedder must be fitted first")
        image = self.normalize(image)
        return float(self.model.get_word_vector(image)[0]) if image else 0.0

    def __getstate__(self) -> dict[str, Any]:
        """Tuần tự hóa mô hình C++ FastText thành chuỗi byte nhị phân để lưu trữ qua joblib."""
        if self.model is None:
            return {"native_model": None}
        with tempfile.TemporaryDirectory(prefix="lolbin-save-") as folder:
            path = Path(folder) / "image.bin"
            self.model.save_model(str(path))
            return {"native_model": path.read_bytes()}

    def __setstate__(self, state: dict[str, Any]) -> None:
        """Khôi phục lại mô hình FastText từ chuỗi byte nhị phân khi load joblib."""
        self.model = None
        if state["native_model"] is not None:
            import fasttext
            with tempfile.TemporaryDirectory(prefix="lolbin-load-") as folder:
                path = Path(folder) / "image.bin"
                path.write_bytes(state["native_model"])
                self.model = fasttext.load_model(str(path))
