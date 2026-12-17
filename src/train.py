"""Fit IsolationForest from a prepared numeric dataset."""
from pathlib import Path
import joblib
import pandas as pd
from .dataset import feature_matrix
from .model import LOLBinDetector


def train_model(dataset: Path, extractor: Path, output: Path, calibration: Path | None = None, calibration_fpr: float = 0.01):
    detector = joblib.load(extractor)
    if not isinstance(detector, LOLBinDetector) or detector.artifact_version != LOLBinDetector.ARTIFACT_VERSION or not detector.extractor.fitted:
        raise ValueError("Run 02_extract_features.py to fit the feature extractor first")
    matrix = feature_matrix(pd.read_csv(dataset))
    detector.model.fit(matrix)
    if calibration is not None:
        if calibration.resolve() == dataset.resolve():
            raise ValueError('Calibration must be separate from training')
        frame = pd.read_csv(calibration)
        if 'Label' not in frame or not frame['Label'].eq(1).all():
            raise ValueError('Calibration requires benign labels only')
        detector.training_report['calibration'] = detector.model.calibrate(feature_matrix(frame), calibration_fpr)
    detector.fitted = True
    detector.training_report.update(input_pairs=len(matrix), dimensions=matrix.shape[1])
    detector.save(output)
    return len(matrix)
