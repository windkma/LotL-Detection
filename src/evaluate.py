"""Ground-truth evaluation with anomalies (-1) as the positive class."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any, Iterable
from pathlib import Path

import pandas as pd
import numpy as np
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from .data_loader import DataLoader, parse_label
from .model import LOLBinDetector
from .features import FEATURE_NAMES
from .dataset import feature_matrix, write_frame


@dataclass(frozen=True)
class EvaluationResult:
    """Metrics plus denominators so undefined rates are not reported as evidence."""

    precision: float
    recall: float
    f1_score: float
    false_positive_rate: float | None
    true_positives: int
    false_positives: int
    true_negatives: int
    false_negatives: int
    evaluated_samples: int
    excluded_samples: int
    labeled_samples: int
    scored_samples: int
    warnings: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["warnings"] = list(self.warnings)
        return result


class Evaluator:
    """Evaluate only labeled, eligible rows, while reporting all exclusions.

    Unknown labels are never silently assigned benign; missing predictions from
    the Microsoft-identity filter are excluded with a visible count. With no
    benign ground truth FPR is None, rather than a misleading zero.
    """

    def evaluate(self, labels: Iterable[int | None], predictions: Iterable[int | None]) -> EvaluationResult:
        labels, predictions = list(labels), list(predictions)
        if len(labels) != len(predictions):
            raise ValueError("Ground truth and predictions must have equal lengths")
        if any(value is not None and value not in {-1, 1} for value in labels + predictions):
            raise ValueError("Only -1 (anomaly), +1 (benign), or None are valid labels")
        usable = [(label, pred) for label, pred in zip(labels, predictions) if label is not None and pred is not None]
        if not usable:
            raise ValueError("No labeled, hash-eligible samples available for evaluation")
        truth = np.asarray([label for label, _ in usable])
        guessed = np.asarray([pred for _, pred in usable])
        # Order [benign, anomaly] => [[TN, FP], [FN, TP]].
        tn, fp, fn, tp = confusion_matrix(truth, guessed, labels=[1, -1]).ravel()
        warnings: list[str] = []
        if not (tn + fp):
            warnings.append("No benign ground truth: false positive rate is undefined")
        if not (tp + fn):
            warnings.append("No malicious ground truth: recall cannot measure detection ability")
        if not (tp + fp):
            warnings.append("No predicted anomalies: precision uses zero_division=0")
        return EvaluationResult(
            precision=float(precision_score(truth, guessed, pos_label=-1, zero_division=0)),
            recall=float(recall_score(truth, guessed, pos_label=-1, zero_division=0)),
            f1_score=float(f1_score(truth, guessed, pos_label=-1, zero_division=0)),
            false_positive_rate=float(fp / (fp + tn)) if fp + tn else None,
            true_positives=int(tp), false_positives=int(fp), true_negatives=int(tn), false_negatives=int(fn),
            evaluated_samples=len(usable), excluded_samples=sum(value is None for value in predictions),
            labeled_samples=sum(value is not None for value in labels),
            scored_samples=sum(value is not None for value in predictions), warnings=tuple(warnings),
        )


def _collect_test_files(inputs: Iterable[Path]) -> tuple[list[Path], list[str]]:
    """Collect distinct test dataset paths and their short dataset names."""
    files = []
    for path in inputs:
        if not path.exists():
            raise FileNotFoundError(path)
        if path.is_dir():
            files.extend(sorted(path.glob("*.csv")))
            files.extend(sorted(path.glob("*.csv.gz")))
            files.extend(p for p in sorted(path.glob("*.jsonl")) if not p.with_suffix(".csv").exists())
        else:
            files.append(path)
    unique_files = list(dict.fromkeys(path.resolve() for path in files))
    if not unique_files:
        raise ValueError("No test datasets found")
    names = [path.name.removesuffix(".gz").rsplit(".", 1)[0] for path in unique_files]
    if len(set(names)) != len(names):
        raise ValueError("Test datasets must have distinct filenames")
    return unique_files, names


def evaluate_datasets(inputs, model_path: Path, output: Path, allow_inferred_microsoft: bool = False):
    files, names = _collect_test_files(inputs)
    detector = LOLBinDetector.load(model_path)
    summary = []
    for path, name in zip(files, names):
        columns = pd.read_csv(path, nrows=0).columns if path.suffix in {".csv", ".gz"} else []
        if set(FEATURE_NAMES).issubset(columns):
            if allow_inferred_microsoft:
                raise ValueError('Inferred identity requires raw process-pair input, not numeric features')
            predictions = pd.read_csv(path)
            matrix = feature_matrix(predictions)
            predictions["prediction"] = detector.model.predict(matrix)
            predictions["anomaly_score"] = detector.model.anomaly_score(matrix)
            labels = [parse_label(value) for value in predictions.get("Label", [None] * len(predictions))]
        else:
            pairs = DataLoader().load(path)
            if not pairs:
                raise ValueError(f"No process pairs in {path}")
            detector.assert_disjoint(pairs)
            if allow_inferred_microsoft:
                pairs = detector.references.infer_microsoft(pairs)
            predictions, _, _ = detector.predict(pairs)
            labels = [pair.label for pair in pairs]
        guessed = [None if pd.isna(value) else int(value) for value in predictions["prediction"]]
        row = {"Dataset": name, "Precision": None, "Recall": None, "F1": None, "FPR": None,
               "TN": 0, "FP": 0, "FN": 0, "TP": 0, "Excluded": sum(value is None for value in guessed), "Unlabeled": sum(value is None for value in labels)}
        row['AttackScored'] = sum(label == -1 and pred is not None for label, pred in zip(labels, guessed))
        row['AttackExcluded'] = sum(label == -1 and pred is None for label, pred in zip(labels, guessed))
        if any(label is not None and prediction is not None for label, prediction in zip(labels, guessed)):
            metrics = Evaluator().evaluate(labels, guessed)
            row.update(Precision=metrics.precision, Recall=metrics.recall, F1=metrics.f1_score,
                       FPR=metrics.false_positive_rate, TN=metrics.true_negatives, FP=metrics.false_positives,
                       FN=metrics.false_negatives, TP=metrics.true_positives, Excluded=metrics.excluded_samples)
            if not row['AttackScored']:
                row.update(Recall=None, F1=None)
                print(f'{name}: no labeled attacks survived the hash filter; recall/F1 cannot measure attack detection.', flush=True)
        destination = output / f"{name}_predictions.csv.gz"
        if destination.resolve() in files or (output / "metrics.csv").resolve() in files:
            raise ValueError("Prediction output would overwrite a test input")
        write_frame(predictions, destination)
        summary.append(row)
    table = pd.DataFrame(summary)
    write_frame(table, output / "metrics.csv")
    print(table.to_string(index=False, float_format=lambda value: f"{value:.4f}"))
    return table
