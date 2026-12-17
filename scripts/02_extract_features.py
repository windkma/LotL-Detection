from pathlib import Path
import argparse
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.dataset import prepare_dataset


def main():
    parser = argparse.ArgumentParser(description="Convert process-pair CSV into 44 features")
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--extractor", type=Path, default=ROOT / "models/features.joblib")
    parser.add_argument("--references", type=Path, default=ROOT / "data/external")
    parser.add_argument("--transform", action="store_true", help="Reuse the fitted extractor for test data")
    parser.add_argument("--offline", action="store_true", help="Use local catalogs without API requests")
    parser.add_argument("--allow-synthetic", action="store_true", help="Explicitly allow synthetic data for a separate training experiment")
    args = parser.parse_args()
    count, excluded = prepare_dataset(args.input, args.output, args.extractor, args.references, args.transform, args.offline, args.allow_synthetic)
    print(f"Saved {count} rows with 44 features to {args.output}. Excluded {excluded} pairs without Microsoft hash evidence or duplicate pairs.")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(1)
