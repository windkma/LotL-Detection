"""Build the reviewed Splunk Table 12 subset using the shared identity/dedup policy.

Full streams are intentionally left unchanged. The former blanket certutil/csc
rules and duplicate-based quota padding are no longer used. First run the shared
builder's audit, then review data/test/benchmarks/table12_annotations.json.
"""

from build_benchmarks_table12 import build


def build_datasets():
    # Rebuild the collection together so aggregate audit tables stay consistent.
    build()


if __name__ == "__main__":
    build_datasets()
