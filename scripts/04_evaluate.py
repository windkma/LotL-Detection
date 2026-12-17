from pathlib import Path
import argparse
import sys
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.evaluate import evaluate_datasets


def main():
    parser = argparse.ArgumentParser(description="Evaluate one test file or all CSV datasets in a directory")
    parser.add_argument("--input", nargs="+", type=Path, default=[ROOT / "data/processed/test"])
    parser.add_argument("--model", type=Path, default=ROOT / "models/detector.joblib")
    parser.add_argument("--output", type=Path, default=ROOT / "reports/evaluate")
    parser.add_argument('--allow-inferred-microsoft', action='store_true', help='Experimental catalog-name/system-path identity; does not verify hashes or change F26')
    args = parser.parse_args()
    evaluate_datasets(args.input, args.model, args.output, args.allow_inferred_microsoft)


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError) as error:
        print(f"Error: {error}", file=sys.stderr)
        raise SystemExit(1)
