"""Process-pair CSV schema and 44-feature datasets for Sysmon process records."""
from pathlib import Path
import csv
import gzip
from tempfile import NamedTemporaryFile

import joblib
import pandas as pd

from .data_loader import DataLoader
from .features import FEATURE_NAMES
from .model import LOLBinDetector, pair_identity
from .enricher import ReferenceDatabase

PROCESS_FIELDS = ("ProcessGuid", "ProcessId", "UtcTime", "Image", "CommandLine", "IntegrityLevel", "SHA256", "OriginalFileName")
PAIR_FIELDS = ("DatasetId", "Computer", "EventID", "ParentProcessGuid", "ParentProcessId", *PROCESS_FIELDS,
               *("Parent" + name for name in PROCESS_FIELDS if name not in {"ProcessGuid", "ProcessId"}), "Label")


def temporary_path(output: Path):
    """Tạo đường dẫn tệp tạm (.part) bên cạnh tệp đích để thực hiện ghi nguyên tử (atomic write)."""
    with NamedTemporaryFile(dir=output.parent, prefix=output.name + ".", suffix=".part", delete=False) as stream:
        return Path(stream.name)


def pair_row(pair):
    """Chuyển đổi một đối tượng ProcessPair thành dict phẳng tương thích với PAIR_FIELDS."""
    row = {"DatasetId": pair.child.dataset_id, "Computer": pair.child.computer, "EventID": 1,
           "ParentProcessGuid": pair.child.parent_process_guid or pair.parent.process_guid,
           "ParentProcessId": pair.child.parent_process_id or pair.parent.process_id, "Label": pair.label}
    attributes = ("process_guid", "process_id", "utc_time", "image", "command_line", "integrity_level", "sha256", "original_file_name")
    for prefix, process in (("", pair.child), ("Parent", pair.parent)):
        for name, attribute in zip(PROCESS_FIELDS, attributes):
            value = getattr(process, attribute)
            row[prefix + name] = value.isoformat() if hasattr(value, "isoformat") else value
    return {name: row[name] for name in PAIR_FIELDS}


def write_pairs(pairs, output: Path):
    """Ghi danh sách ProcessPair ra file CSV (hoặc CSV.GZ nén) một cách an toàn."""
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = temporary_path(output)
    opener = gzip.open if output.suffix == ".gz" else open
    count = 0
    try:
        with opener(temporary, "wt", encoding="utf-8", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=PAIR_FIELDS)
            writer.writeheader()
            for pair in pairs:
                writer.writerow(pair_row(pair))
                count += 1
        if not count:
            raise ValueError("No complete parent-child process pairs found")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    return count


def write_frame(frame: pd.DataFrame, output: Path):
    """Ghi DataFrame đặc trưng ra tệp CSV (hoặc nén .gz nếu có đuôi .gz)."""
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = temporary_path(output)
    try:
        frame.to_csv(temporary, index=False, compression="gzip" if output.suffix == ".gz" else None)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


def prepare_dataset(input_path: Path, output: Path, extractor_path: Path, references: Path, transform=False, offline=False, allow_synthetic=False):
    """Resolve hashes, select Microsoft-associated pairs and extract 44 features.

    Test transformations reuse the fitted corpus and embeddings.
    No log signature fields or signature-validity checks are used.
    Synthetic training requires an explicit experiment opt-in.
    """
    if input_path.resolve() == output.resolve():
        raise ValueError("Input and output must be different files")
    pairs = DataLoader(production=not (transform or allow_synthetic)).load(input_path)
    detector = joblib.load(extractor_path) if transform else LOLBinDetector(ReferenceDatabase(references))
    if not isinstance(detector, LOLBinDetector) or detector.artifact_version != LOLBinDetector.ARTIFACT_VERSION:
        raise ValueError("Rebuild the feature extractor using the current scripts")
    # Update file facts without refitting test corpus statistics or embeddings.
    catalog = ReferenceDatabase(references) if transform else detector.references
    if not offline:
        catalog.resolve_hashes(pairs)
    pairs = catalog.enrich(pairs)
    eligible = []
    seen = set()
    for pair in pairs:
        # Keep pairs with a Microsoft-associated hash on either side.
        if not pair.eligible:
            continue
        child = pair.child
        identity = (child.computer, child.process_guid or child.process_id, child.utc_time,
                    child.image, child.command_line, pair.parent.command_line)
        # Khử trùng lặp khi chuẩn bị tập train
        if not transform and identity in seen:
            continue
        seen.add(identity)
        eligible.append(pair)
    if not eligible:
        raise ValueError("No pairs have a Microsoft-associated hash in the local catalogs")
    if transform:
        if not detector.extractor.fitted:
            raise ValueError("Feature extractor has not been fitted")
    else:
        # Học đặc trưng ngữ liệu và embedding từ tập train hợp lệ
        detector.extractor.fit(eligible)
        detector.training_identities = {pair_identity(pair) for pair in eligible if pair_identity(pair) is not None}
        detector.training_report = {"input_pairs": len(eligible), "dimensions": len(FEATURE_NAMES)}
        if allow_synthetic:
            detector.training_report["synthetic_experiment"] = True
    # Trích xuất ma trận 44 cột đặc trưng
    frame = detector.extractor.transform(eligible)
    frame["Label"] = [pair.label for pair in eligible]
    write_frame(frame, output)
    # Lưu detector (bao gồm cả CorpusEnricher và FastText embedding) cho bước test tái sử dụng
    if not transform:
        extractor_path.parent.mkdir(parents=True, exist_ok=True)
        temporary = temporary_path(extractor_path)
        try:
            joblib.dump(detector, temporary, compress=3)
            temporary.replace(extractor_path)
        finally:
            temporary.unlink(missing_ok=True)
    return len(frame), len(pairs) - len(eligible)


def feature_matrix(frame: pd.DataFrame):
    """Trích xuất ma trận số thực (NumPy / Pandas) 44 cột đúng định dạng từ DataFrame."""
    missing = set(FEATURE_NAMES) - set(frame.columns)
    if missing:
        raise ValueError(f"Dataset is missing {len(missing)} feature columns")
    return frame.loc[:, list(FEATURE_NAMES)].apply(pd.to_numeric, errors="raise")
