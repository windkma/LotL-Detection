"""Refresh catalogs and report hash coverage without changing datasets/models."""
import argparse
import csv
import gzip
import getpass
import os
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.data_loader import ProcessRecord
from src.enricher import ReferenceDatabase
from src.knowledge_base import valid_hash
from src.dataset import temporary_path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input', nargs='+', type=Path)
    parser.add_argument('--references', type=Path, default=ROOT / 'data/external')
    parser.add_argument('--output', type=Path, default=ROOT / 'reports/hash_lookup/coverage.csv')
    parser.add_argument('--echotrail-limit', type=int, default=50, help='Maximum new EchoTrail requests this run')
    parser.add_argument('--offline', action='store_true')
    parser.add_argument('--echotrail-login', action='store_true', help='Prompt for an API key without displaying or saving it')
    args = parser.parse_args()
    if args.echotrail_limit < 0:
        parser.error('--echotrail-limit must be nonnegative')
    if args.echotrail_login:
        if args.offline:
            parser.error('--echotrail-login cannot be combined with --offline')
        os.environ['ECHOTRAIL_API_KEY'] = getpass.getpass('EchoTrail API key (hidden): ').strip()
    inputs = args.input or [ROOT / 'data/raw', ROOT / 'data/processed/train', ROOT / 'data/processed/test', ROOT / 'data/test']
    files = set()
    for entry in inputs:
        if not entry.exists():
            raise FileNotFoundError(entry)
        files.update([entry] if entry.is_file() else [*entry.glob('*.csv'), *entry.glob('*.csv.gz')])
    output = args.output.resolve()
    if output in {p.resolve() for p in files}:
        raise ValueError('Report must not overwrite an input dataset')
    datasets, skipped, hashes = {}, [], set()
    for path in sorted(files):
        opener = gzip.open if path.suffix == '.gz' else open
        with opener(path, 'rt', encoding='utf-8-sig', newline='') as stream:
            reader = csv.DictReader(stream)
            if not {'SHA256', 'ParentSHA256'}.issubset(reader.fieldnames or []):
                skipped.append(path)
                continue
            pairs = []
            for row in reader:
                pair = tuple(valid_hash(row[name]) if row[name].strip() else '' for name in ('ParentSHA256', 'SHA256'))
                pairs.append(pair)
                hashes.update(d for d in pair if d)
            datasets[path] = pairs
    refs = ReferenceDatabase(args.references)
    before = {d for d in hashes if refs.enrich_process(ProcessRecord(sha256=d)).is_microsoft_binary}
    print(f'Scanned {len(datasets)} pair datasets, {len(hashes)} distinct hashes; {len(hashes - before)} lack Microsoft identity', flush=True)
    if not args.offline:
        refs.resolve_digests(hashes, echotrail_limit=args.echotrail_limit)
    microsoft = {d for d in hashes if refs.enrich_process(ProcessRecord(sha256=d)).is_microsoft_binary}
    print(f'Newly identified Microsoft hashes: {len(microsoft - before)}', flush=True)
    echo_path = args.references / 'echotrail.json'
    echo_cache = json.loads(echo_path.read_text(encoding='utf-8')) if echo_path.exists() else {}
    report = []
    for path, pairs in datasets.items():
        own = {d for pair in pairs for d in pair if d}
        eligible = sum(parent in microsoft or child in microsoft for parent, child in pairs)
        pending = sum(refs.needs_echotrail(d) and d not in echo_cache for d in own)
        echo_microsoft = sum(bool(refs.enrich_process(ProcessRecord(sha256=d)).metadata.get('echotrail', {}).get('microsoft')) for d in own if d in refs.echotrail)
        row = dict(Input=str(path.relative_to(ROOT)) if path.is_relative_to(ROOT) else str(path), Pairs=len(pairs),
                   Hashes=len(own), MicrosoftHashes=len(own & microsoft), EligiblePairs=eligible,
                   ExcludedPairs=len(pairs)-eligible, EchoTrailQueried=len(own & echo_cache.keys()),
                   EchoTrailMatches=len(own & refs.echotrail.keys()), EchoTrailMicrosoft=echo_microsoft,
                   EchoTrailPending=pending,
                   Status='checked_offline' if args.offline else 'pending_echo_lookups' if pending else 'checked_available_sources')
        report.append(row)
        print(f'{path.name}: {eligible}/{len(pairs)} eligible pairs', flush=True)
    for path in skipped:
        print(f'Skipped numeric/non-pair dataset: {path.name} (no SHA256/ParentSHA256)', flush=True)
    if not report:
        raise ValueError('No process-pair datasets with hash columns found')
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = temporary_path(output)
    try:
        with temporary.open('w', encoding='utf-8', newline='') as stream:
            writer = csv.DictWriter(stream, fieldnames=list(report[0]))
            writer.writeheader()
            writer.writerows(report)
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError, RuntimeError) as error:
        print(f'Error: {error}', file=sys.stderr)
        raise SystemExit(1)
