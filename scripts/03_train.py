from pathlib import Path
import argparse
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.train import train_model


def main():
    parser = argparse.ArgumentParser(description="Train IsolationForest from a numeric dataset")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--extractor", type=Path, default=ROOT / "models/features.joblib")
    parser.add_argument("--output", type=Path, default=ROOT / "models/detector.joblib")
    parser.add_argument('--calibration', type=Path, help='Separate benign calibration feature CSV')
    parser.add_argument('--calibration-fpr', type=float, default=0.01)
    args = parser.parse_args()
    count = train_model(args.input, args.extractor, args.output, args.calibration, args.calibration_fpr)
    print(f"Trained IsolationForest on {count} rows. Saved model to {args.output}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(1)
