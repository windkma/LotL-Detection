"""API fallback and persistent cache for hashes absent from local catalogs."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import json
from pathlib import Path
import re
from tempfile import NamedTemporaryFile
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

BASE_URL = "https://hashlookup.circl.lu/lookup/sha256/"


def microsoft_publisher(publisher):
    """Recognize publisher metadata on a hash-matched catalog record."""
    publisher = str(publisher or "").strip().lower()
    attributes = dict(re.findall(r"(?:^|[,;])\s*(cn|o)\s*=\s*([^,;]+)", publisher))
    if "o" in attributes:
        return attributes["o"].strip() == "microsoft corporation"
    return attributes.get("cn", publisher).strip() in {
        "microsoft", "microsoft corporation", "microsoft windows", "microsoft windows publisher",
        "microsoft windows hardware compatibility publisher",
    }


def valid_hash(digest):
    digest = digest.strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("Expected a SHA256 consisting of 64 hexadecimal characters")
    return digest


def lookup_online(digest):
    digest = valid_hash(digest)
    for attempt in range(3):
        try:
            request = Request(BASE_URL + digest, headers={"User-Agent": "LotL-Detection", "Accept": "application/json"})
            with urlopen(request, timeout=30) as response:
                record = json.load(response)
            if str(record.get("SHA-256", "")).lower() != digest:
                raise ValueError("CIRCL returned a different or missing SHA256")
            return record
        except HTTPError as error:
            if error.code == 404:
                return None
            if error.code not in {429, 500, 502, 503, 504} or attempt == 2:
                raise
        except OSError:
            if attempt == 2:
                raise
        time.sleep(2 ** attempt)


def record_info(record):
    """Read NSRL manufacturer evidence from an API reply or saved model metadata.

    Product names and package IDs never identify the manufacturer. Conflicting
    manufacturer names/codes remain unknown, even if one entry names Microsoft.
    This is a catalog attribution, not an Authenticode verification.
    """
    product = record.get("ProductCode", record.get("products", {}))
    products = [product] if isinstance(product, dict) else product if isinstance(product, list) else []
    products = [item for item in products if isinstance(item, dict) and item]
    manufacturers = sorted({str(name).strip() for name in [
        *record.get("manufacturers", []),
        *(item["MfgName"] for item in [record, *products] if item.get("MfgName")),
    ] if str(name).strip()})
    codes = {str(code).strip() for code in [
        *record.get("manufacturer_codes", []),
        *(item["MfgCode"] for item in [record, *products] if item.get("MfgCode")),
    ] if str(code).strip()}
    nsrl = "nsrl" in (str(record.get("db", record.get("database", ""))) + " " + str(record.get("source", ""))).lower()
    microsoft_names = {"microsoft", "microsoft corporation", "microsoft corp", "microsoft corp."}
    has_microsoft_name = any(name.casefold() in microsoft_names for name in manufacturers)
    has_other_name = any(name.casefold() not in microsoft_names for name in manufacturers)
    has_microsoft_code = "608" in codes
    has_other_code = bool(codes - {"608"})
    conflict = (has_microsoft_name or has_microsoft_code) and (has_other_name or has_other_code)
    evidence = []
    if nsrl and not conflict:
        if has_microsoft_name:
            evidence.append("manufacturer_name")
        if has_microsoft_code:
            evidence.append("manufacturer_code_608")
    microsoft = True if evidence else False if nsrl and not conflict and (has_other_name or has_other_code) else None
    return {"filename": record.get("FileName", record.get("filename")), "source": record.get("source"),
            "database": record.get("db", record.get("database")), "nsrl_match": nsrl, "products": products,
            "manufacturer_codes": sorted(codes), "manufacturer_conflict": conflict,
            "manufacturers": manufacturers, "microsoft_package_manufacturer": microsoft,
            "microsoft_package_evidence": evidence,
            "trust_score": record.get("hashlookup:trust", record.get("trust_score"))}


def update_cache(digests, output):
    output = Path(output)
    cache = json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}
    digests = {valid_hash(digest) for digest in digests}
    pending = sorted(digests - cache.keys())
    failures = []
    print(f"Looking up {len(pending)} hashes; {len(digests) - len(pending)} already cached", flush=True)
    if not pending:
        return cache
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = {pool.submit(lookup_online, digest): digest for digest in pending}
        for completed, job in enumerate(as_completed(jobs), 1):
            digest = jobs[job]
            try:
                cache[digest] = job.result()
            except (OSError, ValueError) as error:
                failures.append(digest)
                print(f"Lookup failed for {digest}: {error}", flush=True)
            if completed % 100 == 0 or completed == len(pending):
                print(f"Queried {completed}/{len(pending)} hashes", flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=output.parent, prefix=output.name + ".", suffix=".part", delete=False) as stream:
        temporary = Path(stream.name)
    try:
        temporary.write_text(json.dumps(cache, ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        temporary.replace(output)
    finally:
        temporary.unlink(missing_ok=True)
    print(f"Saved {sum(value is not None for value in cache.values())} known-file records to {output}", flush=True)
    if failures:
        raise RuntimeError(f"{len(failures)} lookups failed; successful results were saved. Run again to retry failures.")
    return cache
