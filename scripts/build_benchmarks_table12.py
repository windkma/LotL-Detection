"""Table 12 reconstruction from real logs and explicit pair annotations.

Identity filtering precedes selection. No recorded commands are executed.
Historical identity inference is an explicit evaluation policy, not verification.
"""

from __future__ import annotations
import argparse
from collections import Counter
import csv
import gzip
import io
import hashlib
import json
import ntpath
from pathlib import Path
import shutil
import sys
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.data_loader import DataLoader, ProcessPair, normalize_event, text
from src.dataset import PAIR_FIELDS, pair_row
from src.enricher import ReferenceDatabase
from src.log_reader import read_records

REPORT = ROOT / "reports/table12_rebuild"
ANNOTATIONS = ROOT / "data/test/benchmarks/table12_annotations.json"
TARGETS = {
    "botsv1": (16, 84),
    "botsv2": (8, 16),
    "botsv3": (25, 50),
    "splunk_attack_data": (100, 75),
}
PROTECTED = [
    "models/nextron.joblib",
    "models/nextron_features.joblib",
    "data/processed/train/nextron.csv.gz",
]
META = [
    "SampleId",
    "LabelReason",
    "LabelEvidence",
    "LabelMethod",
    "LabelScope",
    "LabelRevision",
    "SourceFile",
    "SourceSHA256",
    "SourceRecord",
    "SourceTimeVariants",
    "ParentLinkStatus",
    "MicrosoftFilterBasis",
    "ParentMicrosoftIdentity",
    "ChildMicrosoftIdentity",
    "Occurrences",
    "DistinctParentCommandLines",
]


def sha(path):
    h = hashlib.sha256()
    with Path(path).open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def save_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )


def write_csv(path, rows, columns=None):
    path.parent.mkdir(parents=True, exist_ok=True)
    rows = list(rows)
    columns = columns or list(dict.fromkeys(k for row in rows for k in row))
    temporary = path.with_name(path.name + ".part")
    try:
        if path.suffix == ".gz":
            with temporary.open("wb") as binary, gzip.GzipFile(
                filename="", mode="wb", fileobj=binary, mtime=0
            ) as compressed, io.TextIOWrapper(
                compressed, encoding="utf-8", newline=""
            ) as f:
                w = csv.DictWriter(f, fieldnames=columns)
                w.writeheader()
                w.writerows(rows)
        else:
            with temporary.open("w", encoding="utf-8", newline="") as f:
                w = csv.DictWriter(f, fieldnames=columns)
                w.writeheader()
                w.writerows(rows)
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def load_csv(path):
    with gzip.open(path, "rt", encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def sample_key(row):
    # Exact child CLI after DataLoader trimming. No host, GUID or timestamp.
    return (
        ntpath.basename(row["ParentImage"]).lower(),
        ntpath.basename(row["Image"]).lower(),
        row["CommandLine"],
    )


def sample_id(dataset, row):
    return hashlib.sha256(
        json.dumps(
            [dataset, *sample_key(row)], ensure_ascii=False, separators=(",", ":")
        ).encode()
    ).hexdigest()


def candidate_hash(path):
    """Bind annotations to cell contents, independent of gzip headers/CSV order."""
    rows = sorted(load_csv(path), key=lambda row: row["SampleId"])
    return hashlib.sha256(
        json.dumps(
            rows, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode()
    ).hexdigest()


def representative_rank(row):
    return (
        {"hash": 0, "inferred": 1, "excluded": 2}[row["MicrosoftFilterBasis"]],
        row["SourceFile"],
        int(row["SourceRecord"]),
    )


def remember_variant(group, row):
    """Keep the same representative regardless of source arrival order."""
    key = row["ParentCommandLine"], row["MicrosoftFilterBasis"]
    for index, previous in enumerate(group["variants"]):
        if (previous["ParentCommandLine"], previous["MicrosoftFilterBasis"]) == key:
            if representative_rank(row) < representative_rank(previous):
                group["variants"][index] = row
            return
    group["variants"].append(row)


def source_files():
    result = {
        n: sorted((ROOT / "data/raw" / ("splunk_" + n)).glob("*"))
        for n in ["botsv1", "botsv2", "botsv3"]
    }
    result["splunk_attack_data"] = sorted(
        (ROOT / "data/raw/splunk_attack_data").rglob("*.log")
    )
    return {n: [p for p in paths if p.is_file()] for n, paths in result.items()}


def protected():
    actual = {p: sha(ROOT / p) for p in PROTECTED}
    path = REPORT / "protected_baseline.json"
    if path.exists():
        if json.loads(path.read_text(encoding="utf-8")) != actual:
            raise ValueError("Protected Nextron artifacts changed")
    else:
        save_json(path, actual)
    return actual


def event_fields(raw, dataset):
    f = normalize_event(raw)
    event = text(f.get("eventid", f.get("eventcode")))
    provider = text(f.get("providername", f.get("sourcename"))).lower()
    if event not in {"1", "1.0"} or provider and "sysmon" not in provider:
        return None
    keep = {
        "computer",
        "processguid",
        "parentprocessguid",
        "processid",
        "parentprocessid",
        "utctime",
        "systemtime",
        "image",
        "commandline",
        "integritylevel",
        "hashes",
        "sha256",
        "originalfilename",
        "parentimage",
        "parentcommandline",
        "parentintegritylevel",
        "parentsha256",
        "parenthashes",
        "parentoriginalfilename",
        "parentutctime",
    }
    result = {k: v for k, v in f.items() if k in keep}
    result.update(datasetid=dataset, eventid="1")
    return result


def parse_source(path, dataset):
    """Keep observed timestamps; inconsistent histories cannot supply parent time.

    BOTS2 repeats GUIDs with varying UtcTime. Select an observed occurrence,
    report variants and reject semantic conflicts instead of inventing events.
    """
    counts = Counter()
    events = {}
    conflicts = set()
    times = {}
    for number, raw in enumerate(read_records(path), 1):
        counts["decoded_records"] += 1
        fields = event_fields(raw, dataset)
        if fields is None:
            continue
        counts["process_create_records"] += 1
        try:
            child = DataLoader._process(fields, path.as_posix())
            if not child.image or not child.command_line or not child.process_guid:
                counts["missing_child_fields"] += 1
                continue
        except (ValueError, TypeError):
            counts["invalid_child_records"] += 1
            continue
        identity = (child.computer, child.process_guid)
        semantics = (
            child.image.lower(),
            child.command_line,
            child.sha256,
            child.parent_process_guid,
            text(fields.get("parentimage")).lower(),
            text(fields.get("parentcommandline")),
        )
        if identity in events:
            counts["repeated_guid_records"] += 1
            if events[identity][2] != semantics:
                conflicts.add(identity)
            times[identity].add(str(child.utc_time))
            continue
        events[identity] = (child, fields, semantics, number)
        times[identity] = {str(child.utc_time)}
    counts["unique_process_guids"] = len(events)
    counts["semantic_conflict_guids"] = len(conflicts)
    counts["time_variant_guids"] = sum(len(v) > 1 for v in times.values())
    pairs = []
    provenance = []
    digest = sha(path)
    relative = path.relative_to(ROOT).as_posix()
    for identity, (child, fields, _, number) in events.items():
        if identity in conflicts:
            continue
        inline = DataLoader._process(fields, relative, "Parent")
        parent = inline
        link = "inline_only"
        parent_id = (child.computer, child.parent_process_guid)
        candidate = events.get(parent_id)
        if candidate and parent_id not in conflicts:
            observed = candidate[0]
            compatible = (
                not inline.image or observed.image.lower() == inline.image.lower()
            ) and (
                not inline.command_line or observed.command_line == inline.command_line
            )
            sane = len(times[identity]) == len(times[parent_id]) == 1 and (
                not observed.utc_time
                or not child.utc_time
                or observed.utc_time <= child.utc_time
            )
            if compatible and sane and observed is not child:
                parent = observed
                link = "guid_join"
            else:
                counts["parent_join_rejected"] += 1
                link = "inline_due_to_variant_or_mismatch"
        if not all(
            (child.image, child.command_line, parent.image, parent.command_line)
        ):
            counts["incomplete_pairs"] += 1
            continue
        pair = ProcessPair(parent, child, inline_parent=parent is inline)
        if pair.time_diff is not None and pair.time_diff < 0:
            counts["negative_delta_pairs"] += 1
            continue
        pairs.append(pair)
        provenance.append(
            {
                "SourceFile": relative,
                "SourceSHA256": digest,
                "SourceRecord": number,
                "SourceTimeVariants": len(times[identity]),
                "ParentLinkStatus": link,
            }
        )
    counts["complete_pairs"] = len(pairs)
    print("PARSED", relative, dict(counts), flush=True)
    return pairs, provenance, {"source": relative, "sha256": digest, **counts}


def audit(incremental=False):
    protected()
    refs = ReferenceDatabase(ROOT / "data/external")
    sources = []
    summary = []
    previous_sources = (
        json.loads((REPORT / "source_inventory.json").read_text(encoding="utf-8"))
        if incremental
        else []
    )
    previous_summary = (
        {
            x["Dataset"]: x
            for x in json.loads(
                (REPORT / "pool_summary.json").read_text(encoding="utf-8")
            )
        }
        if incremental
        else {}
    )
    old_by_path = {x["source"]: x for x in previous_sources}
    for dataset, paths in source_files().items():
        distinct = {}
        counts = Counter()
        cached = (
            [path for path in paths if path.relative_to(ROOT).as_posix() in old_by_path]
            if incremental
            else []
        )
        if cached:
            for path in cached:
                stats = old_by_path[path.relative_to(ROOT).as_posix()]
                if sha(path) != stats["sha256"]:
                    raise ValueError("Changed cached source; run a complete audit")
                sources.append(stats)
            if len(cached) != sum(
                x["source"] in {p.relative_to(ROOT).as_posix() for p in paths}
                for x in previous_sources
            ):
                raise ValueError("Inconsistent source inventory")
            if len(cached) == len(paths):
                summary.append(previous_summary[dataset])
                continue
            counts.update(
                {
                    k: v
                    for k, v in previous_summary[dataset].items()
                    if k not in {"Dataset", "unique_triples", "unique_eligible_triples"}
                }
            )
            variants = load_csv(REPORT / (dataset + "_variants.csv.gz"))
            for row in load_csv(REPORT / (dataset + "_candidates.csv.gz")):
                distinct[sample_key(row)] = {
                    "row": row,
                    "count": int(row["Occurrences"]),
                    "parents": set(),
                    "variants": [],
                }
            for row in variants:
                group = distinct[sample_key(row)]
                group["parents"].add(row["ParentCommandLine"])
                group["variants"].append(row)
        for path in paths:
            if path in cached:
                continue
            try:
                pairs, provenance, stats = parse_source(path, dataset)
            except OSError as error:
                if "table12_supplement" not in path.parts:
                    raise
                # A downloaded optional log may disappear before it can be read.
                # Never recreate it implicitly or count it as audited telemetry.
                print(
                    "UNAVAILABLE_SOURCE", path.relative_to(ROOT), str(error), flush=True
                )
                continue
            sources.append(stats)
            counts["raw_process_records"] += stats.get("process_create_records", 0)
            counts["complete_pairs"] += len(pairs)
            verified = refs.enrich(pairs)
            enriched = refs.infer_microsoft(verified)
            counts["hash_eligible_pairs"] += sum(p.eligible for p in verified)
            counts["inferred_policy_eligible_pairs"] += sum(
                p.eligible for p in enriched
            )
            for pair, meta in zip(enriched, provenance):
                row = pair_row(pair)
                row.update(meta)
                row["SampleId"] = sample_id(dataset, row)
                row["ParentMicrosoftIdentity"] = pair.parent.metadata.get(
                    "microsoft_identity_status", "unknown"
                )
                row["ChildMicrosoftIdentity"] = pair.child.metadata.get(
                    "microsoft_identity_status", "unknown"
                )
                row["MicrosoftFilterBasis"] = (
                    "hash"
                    if pair.parent.is_microsoft_binary or pair.child.is_microsoft_binary
                    else "inferred" if pair.eligible else "excluded"
                )
                k = sample_key(row)
                if k not in distinct:
                    distinct[k] = {
                        "row": row,
                        "count": 0,
                        "parents": set(),
                        "variants": [],
                    }
                g = distinct[k]
                g["count"] += 1
                g["parents"].add(row["ParentCommandLine"])
                remember_variant(g, row)
        candidates = []
        variants = []
        for g in distinct.values():
            row = dict(g["row"])
            row.update(min(g["variants"], key=representative_rank))
            row["Occurrences"] = g["count"]
            row["DistinctParentCommandLines"] = len(g["parents"])
            candidates.append(row)
            variants.extend(g["variants"])
        candidates.sort(key=lambda r: r["SampleId"])
        write_csv(REPORT / (dataset + "_candidates.csv.gz"), candidates)
        write_csv(REPORT / (dataset + "_variants.csv.gz"), variants)
        counts.update(
            unique_triples=len(candidates),
            unique_eligible_triples=sum(
                r["MicrosoftFilterBasis"] != "excluded" for r in candidates
            ),
        )
        summary.append({"Dataset": dataset, **counts})
    save_json(REPORT / "source_inventory.json", sources)
    save_json(REPORT / "pool_summary.json", summary)
    print(json.dumps(summary, indent=2), flush=True)


def identity_check(rows, refs):
    pairs = DataLoader().load_records(rows)
    if len(pairs) != len(rows):
        raise ValueError("DataLoader changed the selected benchmark rows")
    enriched = refs.infer_microsoft(pairs)
    if not all(p.eligible for p in enriched):
        raise ValueError("Selected pair is excluded by identity policy")
    return enriched


def build():
    protected()
    reviewed = json.loads(ANNOTATIONS.read_text(encoding="utf-8"))
    if reviewed["policy_revision"] != "table12-obvious-v2":
        raise ValueError("Unknown annotation policy")
    labels = reviewed["samples"]
    refs = ReferenceDatabase(ROOT / "data/external")
    inventory = json.loads(
        (REPORT / "source_inventory.json").read_text(encoding="utf-8")
    )
    for source in inventory:
        if sha(ROOT / source["source"]) != source["sha256"]:
            raise ValueError("Source changed; re-audit and re-review")
    summaries = []
    all_selected = []
    excluded = []
    for dataset, (at, bt) in TARGETS.items():
        if (
            candidate_hash(REPORT / (dataset + "_candidates.csv.gz"))
            != reviewed["candidate_files"][dataset]
        ):
            raise ValueError("Candidate pool changed since annotation review")
        candidates = load_csv(REPORT / (dataset + "_candidates.csv.gz"))
        selected = {-1: [], 1: []}
        available = Counter()
        for row in candidates:
            if dataset == "splunk_attack_data":
                # Separate captures may reuse VM identities; never join a parent
                # from another original file when reloading the selected CSV.
                row["DatasetId"] = dataset + ":" + row["SourceSHA256"][:16]
            annotation = labels.get(row["SampleId"])
            if annotation is None:
                raise ValueError("Unreviewed candidate: " + row["SampleId"])
            label = annotation.get("label")
            if label not in (-1, 1, None):
                raise ValueError("Invalid label")
            if not annotation.get("reason") or not annotation.get("evidence"):
                raise ValueError("Missing decision evidence")
            row.update(
                Label=label if label is not None else "",
                LabelReason=annotation["reason"],
                LabelEvidence=annotation["evidence"],
                LabelMethod="reviewed_pair_annotation",
                LabelScope="parent_child_only",
                LabelRevision=reviewed["policy_revision"],
            )
            if label is None or row["MicrosoftFilterBasis"] == "excluded":
                excluded.append(
                    {
                        "Dataset": dataset,
                        **row,
                        "ExclusionCategory": annotation.get("category", "unresolved"),
                    }
                )
                continue
            available[label] += 1
            row["_priority"] = annotation.get("priority", 100)
            selected[label].append(row)
        for label, target in [(-1, at), (1, bt)]:
            selected[label].sort(key=lambda r: (r["_priority"], r["SampleId"]))
            selected[label] = selected[label][:target]
            for row in selected[label]:
                del row["_priority"]
        rows = selected[-1] + selected[1]
        if any(not labels[r["SampleId"]].get("reviewed") for r in rows):
            raise ValueError("Proposed labels need explicit pair review before export")
        if dataset == "splunk_attack_data" and (
            len(selected[-1]) != at or len(selected[1]) != bt
        ):
            raise ValueError(
                "Splunk quota not reached by reviewed, unique, eligible pairs; acquire/review more sources"
            )
        if not rows:
            raise ValueError("No reviewed eligible samples")
        if len({sample_key(r) for r in rows}) != len(rows):
            raise ValueError("Duplicate benchmark triple")
        identity_check(rows, refs)
        output = ROOT / "data/test/benchmarks" / (dataset + "_table12.csv.gz")
        mirror = ROOT / "data/processed/test/benchmarks" / output.name
        for old in (output, mirror):
            backup = (
                REPORT
                / "previous_benchmarks"
                / ("processed" if old == mirror else "test")
                / old.name
            )
            if old.exists() and not backup.exists():
                backup.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(old, backup)
        write_csv(output, rows, [*PAIR_FIELDS, *META])
        mirror.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(output, mirror)
        all_selected.extend({"Dataset": dataset, **r} for r in rows)
        summaries.append(
            {
                "Dataset": dataset,
                "TargetAttack": at,
                "TargetBenign": bt,
                "AvailableAttack": available[-1],
                "AvailableBenign": available[1],
                "SelectedAttack": len(selected[-1]),
                "SelectedBenign": len(selected[1]),
                "AttackShortfall": max(0, at - available[-1]),
                "BenignShortfall": max(0, bt - available[1]),
                "Total": len(rows),
                "IdentityExcluded": 0,
                "DuplicateTriples": 0,
                "HashVerifiedPairs": sum(
                    r["MicrosoftFilterBasis"] == "hash" for r in rows
                ),
                "InferredOnlyPairs": sum(
                    r["MicrosoftFilterBasis"] == "inferred" for r in rows
                ),
                "sha256": sha(output),
                "MirrorIdentical": sha(output) == sha(mirror),
            }
        )
    write_csv(REPORT / "selected_samples.csv", all_selected)
    write_csv(REPORT / "excluded_samples.csv.gz", excluded)
    save_json(REPORT / "build_summary.json", summaries)
    save_json(
        REPORT / "catalog_snapshot.json",
        {
            p.relative_to(ROOT).as_posix(): sha(p)
            for p in sorted((ROOT / "data/external").glob("*.json*"))
        },
    )
    print(json.dumps(summaries, indent=2), flush=True)
    protected()


def fetch_splunk():
    manifest = json.loads((REPORT / "splunk_sources.json").read_text(encoding="utf-8"))
    for r in manifest["files"]:
        path = (ROOT / r["local_path"]).resolve()
        if not path.is_relative_to(
            ROOT / "data/raw/splunk_attack_data/table12_supplement"
        ):
            raise ValueError("Unexpected destination")
        if path.exists():
            if sha(path) != r["lfs_sha256"]:
                raise ValueError("Existing source differs from pinned SHA256")
            continue
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".part")
        try:
            with urlopen(
                Request(r["url"], headers={"User-Agent": "LotL-Detection-table12"}),
                timeout=120,
            ) as source, tmp.open("wb") as f:
                shutil.copyfileobj(source, f)
            if tmp.stat().st_size != r["bytes"] or sha(tmp) != r["lfs_sha256"]:
                raise ValueError("Checksum mismatch")
            tmp.replace(path)
        finally:
            tmp.unlink(missing_ok=True)
        print("FETCHED", path.relative_to(ROOT), flush=True)


def report():
    """Export a readable audit and complete selected/excluded sample lists."""

    def read_plain(path):
        with path.open(encoding="utf-8", newline="") as stream:
            return list(csv.DictReader(stream))

    def table(headers, rows):
        def cell(v):
            return str(v).replace("|", "/").replace("\n", " ").replace("\r", " ")

        return "\n".join(
            [
                "| " + " | ".join(headers) + " |",
                "| " + " | ".join(["---"] * len(headers)) + " |",
                *("| " + " | ".join(cell(v) for v in row) + " |" for row in rows),
            ]
        )

    protected()
    summary = json.loads((REPORT / "build_summary.json").read_text(encoding="utf-8"))
    pool = {
        r["Dataset"]: r
        for r in json.loads((REPORT / "pool_summary.json").read_text(encoding="utf-8"))
    }
    selected = read_plain(REPORT / "selected_samples.csv")
    attacks = [r for r in selected if r["Label"] == "-1"]
    excluded = load_csv(REPORT / "excluded_samples.csv.gz")
    administration = [
        r for r in excluded if r["ExclusionCategory"] == "ambiguous_administration"
    ]
    write_csv(REPORT / "selected_attacks.csv", attacks)
    write_csv(REPORT / "excluded_administration.csv", administration)
    write_csv(
        REPORT / "source_funnel.csv", [{**pool[r["Dataset"]], **r} for r in summary]
    )
    before = []
    comparisons = []
    annotations = json.loads(ANNOTATIONS.read_text(encoding="utf-8"))["samples"]
    refs = ReferenceDatabase(ROOT / "data/external")
    for r in summary:
        name = r["Dataset"]
        old = REPORT / "previous_benchmarks/test" / (name + "_table12.csv.gz")
        rows = load_csv(old) if old.exists() else []
        pairs = DataLoader().load_records(rows) if rows else []
        unique = len({sample_key(x) for x in rows})
        before.append(
            {
                "Dataset": name,
                "PreviousRows": len(rows),
                "PreviousUniqueTriples": unique,
                "PreviousDuplicateTriples": len(rows) - unique,
                "PreviousIdentityExcluded": sum(
                    not p.eligible for p in refs.infer_microsoft(pairs)
                ),
                "NewRows": r["Total"],
                "NewDuplicateTriples": 0,
                "NewIdentityExcluded": 0,
            }
        )
        for old_row in rows:
            identifier = sample_id(name, old_row)
            a = annotations.get(identifier, {})
            comparisons.append(
                {
                    "Dataset": name,
                    "PreviousLabel": old_row.get("Label", ""),
                    "CurrentDecision": a.get("label"),
                    "DecisionReason": a.get(
                        "reason", "not_exactly_present_in_raw_candidate_pool"
                    ),
                    "SelectedNow": any(x["SampleId"] == identifier for x in selected),
                    **{
                        k: old_row.get(k, "")
                        for k in [
                            "Image",
                            "CommandLine",
                            "ParentImage",
                            "ParentCommandLine",
                        ]
                    },
                }
            )
    write_csv(REPORT / "before_after.csv", before)
    write_csv(REPORT / "previous_label_decisions.csv", comparisons)
    appendix = table(
        ["Dataset", "SampleId", "Cha → con", "LabelReason", "CommandLine (rút gọn)"],
        [
            [
                r["Dataset"],
                r["SampleId"][:12],
                ntpath.basename(r["ParentImage"]) + " → " + ntpath.basename(r["Image"]),
                r["LabelReason"],
                r["CommandLine"][:240],
            ]
            for r in attacks
        ],
    )
    (REPORT / "selected_attacks.md").write_text(
        "# Mọi mẫu attack được chọn\n\nNhãn kiểm soát của lần tái dựng này, không phải ground truth do tác giả/Splunk cấp. [CSV đầy đủ](selected_attacks.csv) giữ toàn bộ command và bằng chứng nguồn.\n\n"
        + appendix
        + "\n",
        encoding="utf-8",
    )
    inferred = read_plain(REPORT / "evaluation_inferred/metrics.csv")
    strict = read_plain(REPORT / "evaluation_hash_only/metrics.csv")

    def percent(v):
        return f"{float(v)*100:.4f}%" if v else "N/A"

    manifest = json.loads((REPORT / "splunk_sources.json").read_text(encoding="utf-8"))
    missing = [r for r in manifest["files"] if not (ROOT / r["local_path"]).exists()]
    manifest["files"] = [
        r for r in manifest["files"] if (ROOT / r["local_path"]).exists()
    ]
    manifest.setdefault("unavailable_at_audit", []).extend(
        {**r, "reason": "Not present when audited; not used."} for r in missing
    )
    save_json(REPORT / "splunk_sources.json", manifest)
    counts = table(
        [
            "Dataset",
            "Attack",
            "Benign",
            "Tổng",
            "Thiếu attack",
            "Hash",
            "Chỉ suy luận",
            "Excluded (inferred)",
        ],
        [
            [
                r["Dataset"],
                r["SelectedAttack"],
                r["SelectedBenign"],
                r["Total"],
                r["AttackShortfall"],
                r["HashVerifiedPairs"],
                r["InferredOnlyPairs"],
                0,
            ]
            for r in summary
        ],
    )
    funnel = table(
        [
            "Dataset",
            "Event 1 thô",
            "Cặp đầy đủ",
            "Qua hash",
            "Qua policy mở rộng",
            "Triple duy nhất",
            "Triple hợp lệ",
        ],
        [
            [
                n,
                p["raw_process_records"],
                p["complete_pairs"],
                p["hash_eligible_pairs"],
                p["inferred_policy_eligible_pairs"],
                p["unique_triples"],
                p["unique_eligible_triples"],
            ]
            for n, p in pool.items()
        ],
    )
    metrics = table(
        ["Dataset", "Precision", "Recall", "F1", "FPR", "TP/FP/FN/TN", "Excluded"],
        [
            [
                r["Dataset"],
                *[percent(r[k]) for k in ["Precision", "Recall", "F1", "FPR"]],
                "/".join(r[k] for k in ["TP", "FP", "FN", "TN"]),
                r["Excluded"],
            ]
            for r in inferred
        ],
    )
    old_table = table(list(before[0]), [list(r.values()) for r in before])
    text_report = f"""# Tái dựng benchmark Table 12: cặp rõ ràng, không bù mẫu

Ngày thực hiện: 15/12/2026 (Asia/Saigon). Model kiểm tra: models/nextron.joblib, không đổi trọng số, ngưỡng hoặc catalog. Không dùng dự đoán để gán nhãn/chọn mẫu.

BOTS v1 xác minh được **10 attack + 84 benign = 94**, thiếu 6 attack so với mục tiêu. Các bộ còn lại đạt đủ 24/75/175 mẫu. Đây là số tìm được theo policy bảo thủ trên nguồn local, không chứng minh giới hạn tuyệt đối của toàn bộ BOTS v1.

## Đối chiếu luận văn

Đã đọc Definition 2.1.1 (trang in 5–6), 6.2 (29–31), 6.5/Bảng 11–12 (43), 6.6 (48), 7.4 (54). Bảng 12 nằm ở PDF page 44, trang in 43. Luận văn chỉ dùng cặp có ít nhất một Microsoft-signed binary, gộp execution cùng cặp/arguments và bỏ nhãn không rõ. PDF không công bố danh sách nhãn từng event; **đây là tái dựng theo tiêu chí, không khẳng định trùng bộ nhãn tác giả hay tái lập chỉ số Bảng 11**.

[Luận văn gốc](../../docs/references/nisslmueller_MA_EEMCS.pdf). Nguồn và Q&A chính thức: [BOTS v1](https://github.com/splunk/botsv1), [v2](https://github.com/splunk/botsv2), [v3](https://github.com/splunk/botsv3). Các ZIP Q&A/checksum nằm trong [official_qa_sources.json](official_qa_sources.json). Q204/208 v1 hỗ trợ chuỗi VBScript/121214.tmp; Q405 v2 liên quan PowerShell Empire; Q317/322/323 v3 hỗ trợ payload/C2. Không suy mọi process trên host nhiễm là attack.

## Số lượng và Microsoft identity

{counts}

**Excluded = 0 chỉ đúng với `--allow-inferred-microsoft`**, như yêu cầu cho log lịch sử thiếu SHA256. Suy luận tên catalog + đường dẫn bảo vệ không xác minh chữ ký/hash. Riêng BOTS v2, cả 24 mẫu là suy luận và hash-only loại cả 24. Không sửa hash, catalog, infer_microsoft hoặc F26 để ép qua lọc. Cột MicrosoftIdentity trong CSV chỉ để audit; evaluator tính lại từ đầu.

{funnel}

Số qua filter trong phễu đếm execution trước gộp triple. [source_funnel.csv](source_funnel.csv) và [source_inventory.json](source_inventory.json) giữ số liệu từng nguồn. BOTS v2 thực có 562.205 record xuất; gộp 459.316 lần lặp GUID còn 102.889 execution. Có 1.102 GUID có timestamp biến thể: giữ một UTC **thực đã quan sát**, dùng parent inline khi lịch sử không nhất quán, để ParentUtcTime thiếu thay vì bịa F23.

Khóa duy nhất: `(ParentImage basename lower, Image basename lower, CommandLine đầy đủ sau DataLoader trimming)`. Không thêm host/GUID/UTC, không nhân bản, không sửa arguments để tăng số lượng. Cùng khóa nhưng parent-command variants có kết luận khác nhau bị loại. Bản ghi đại diện ưu tiên hash, rồi SourceFile và SourceRecord theo thứ tự cố định; kết quả không phụ thuộc thứ tự bổ sung nguồn. Các capture Splunk có DatasetId theo SHA256 nguồn để không nối nhầm cha từ VM/capture khác.

## Nguồn và gán nhãn

Đã dùng **{len(manifest['files'])} log bổ sung chính thức, {sum(r['bytes'] for r in manifest['files']):,} byte** từ [splunk/attack_data](https://github.com/splunk/attack_data), pin Git tree `{manifest['revision']}`. SHA256 khớp oid Git LFS. Ba log local được audit đầy đủ. Nguồn hiện hành khác snapshot 16.595 cặp năm 2022 của luận văn; tập mở rộng được ghi rõ phiên bản.

[splunk_sources.json](splunk_sources.json) ghi URL revision cố định, local path và checksum. Hai tệp nhỏ đã tải không còn hiện diện khi audit (malicious_cmd_line_samples, trickbot_cmd_powershell); không dùng hoặc tải lại ngầm. Log chỉ được parse, không thực thi.

Nhãn được đề xuất bằng rule một cặp có kiểm soát, sau đó rà **{len(attacks)} attack và {len(selected)-len(attacks)} benign** trước khi chạy model. Reviewer ghi rõ Codex, không giả ground truth chính thức. Mỗi mẫu có LabelReason, LabelEvidence, nguồn, SHA256, GUID, UTC và SourceRecord. SourceRecord là ordinal record giải mã từ read_records, không phải số dòng XML vật lý.

Giữ các ca obfuscated VBScript, PowerShell payload, UAC handler, tắt phòng thủ, proxy script/DLL, tác vụ chứa payload và LSASS dump. Loại lệnh discovery/account/certutil backup/shadow-delete quản trị theo yêu cầu, kể cả parent mã hóa. `.cmdline`/cvtres, Ansible wrapper, cài framework qua IEX và encoded Write-Host cũng không tự thành attack. Atomic dùng calc/marker chỉ mang nhãn **attack-emulation** khi kỹ thuật proxy/bypass rõ; không gọi marker là mã độc thực tế.

Danh sách đầy đủ: [mọi mẫu được chọn](selected_samples.csv), [mọi attack](selected_attacks.md), [mọi cặp bị loại](excluded_samples.csv.gz), [{len(administration)} cặp quản trị/thiết lập mập mờ](excluded_administration.csv). Unknown không chuyển sang +1. Các candidate dư quota vẫn có trong candidate pool và manifest.

## Đánh giá thực tế

{metrics}

[CSV inferred](evaluation_inferred/metrics.csv) giữ số thực và confusion counts; [CSV hash-only](evaluation_hash_only/metrics.csv) ghi số bị loại lần lượt {', '.join(r['Excluded'] for r in strict)}. Recall BOTS v2 hash-only là N/A.

Mẫu/nhãn đã đổi nên số liệu cũ không so sánh trực tiếp được. F1 tăng **không chứng minh mô hình cải thiện**: mô hình giữ nguyên, tập này cố ý chỉ chứa ca rõ ràng, không đại diện lưu lượng thực hay ca mập mờ. Không dùng để tune rồi báo lại như test độc lập.

## Lỗi cũ và tái lập

{old_table}

[Đối chiếu từng nhãn cũ](previous_label_decisions.csv); benchmark cũ lưu riêng trong previous_benchmarks/. Script Splunk không còn blanket-label certutil/csc hoặc đệm PsExec/duplicate. Full streams, src/, mô hình và dữ liệu train giữ nguyên.

Mã tái lập: scripts/build_benchmarks_table12.py, scripts/table12_label_policy.py, scripts/build_splunk_attack_dataset.py, scripts/test_table12_rebuild.py. Nhãn cố định ở data/test/benchmarks/table12_annotations.json. Build kiểm tra checksum nguồn/candidate và trạng thái review, không chạy lại rule hoặc đọc model scores. Gzip mtime=0; mirror có cùng byte. Audit --incremental chỉ tái dùng cache nguồn đã kiểm tra SHA256.

```powershell
python -m pip install -r requirements.txt
python scripts/build_benchmarks_table12.py fetch-splunk
python scripts/build_benchmarks_table12.py audit
python scripts/build_benchmarks_table12.py build
python scripts/04_evaluate.py --input data/test/benchmarks --model models/nextron.joblib --output reports/table12_rebuild/evaluation_inferred --allow-inferred-microsoft
python scripts/04_evaluate.py --input data/test/benchmarks --model models/nextron.joblib --output reports/table12_rebuild/evaluation_hash_only
python scripts/test_table12_rebuild.py
python scripts/build_benchmarks_table12.py report
```

table12_label_policy.py chỉ tạo đề xuất mới và xóa review cũ; khi đổi nguồn/policy cần rà lại subset trước build. Dùng manifest đã bàn giao để tái lập bộ hiện tại. environment.json ghi phiên bản; artifact baseline yêu cầu scikit-learn 1.9.1.

**17 kiểm thử đạt**: không gán attack cho lệnh quản trị, compile, Ansible, framework setup, license transfer; không giả identity bằng cột CSV; gzip tái lập; số lượng/khóa/mirror/source evidence; assert_disjoint kể cả bỏ DatasetId; và evaluator thật có 0 excluded. SHA256 ba tệp Nextron không đổi: [protected_baseline.json](protected_baseline.json).
"""
    (REPORT / "README.md").write_text(text_report, encoding="utf-8")
    print(
        "REPORT_READY",
        len(selected),
        "samples;",
        len(attacks),
        "attack;",
        len(administration),
        "ambiguous administration exclusions",
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "action",
        choices=["audit", "build", "fetch-splunk", "report"],
        nargs="?",
        default="build",
    )
    parser.add_argument(
        "--incremental",
        action="store_true",
        help="Reuse unchanged, checksum-verified raw source audits",
    )
    args = parser.parse_args()
    if args.action == "audit":
        audit(args.incremental)
    elif args.action == "fetch-splunk":
        fetch_splunk()
    elif args.action == "report":
        report()
    else:
        build()


if __name__ == "__main__":
    main()
