"""Optional EchoTrail hash lookup; only hash-attributed publishers identify files."""
import json
import os
from pathlib import Path
import time
from tempfile import NamedTemporaryFile
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .knowledge_base import microsoft_publisher, valid_hash

API_URL = "https://api.echotrail.io/v1/process/"


def record_info(digest, record):
    """Do not transfer a process-name profile's publisher to an arbitrary hash."""
    digest = valid_hash(digest)
    if not isinstance(record, dict) or str(record.get("requested_hash", "")).lower() != digest:
        raise ValueError("EchoTrail response does not confirm the requested SHA256")
    attribution = record.get("resolved_via", [])
    attribution = [attribution] if isinstance(attribution, dict) else attribution
    if not isinstance(attribution, list) or any(not isinstance(item, dict) for item in attribution):
        raise ValueError("Invalid EchoTrail hash attribution")
    publishers = {str(item["publisher"]).strip() for item in attribution if item.get("publisher")}
    malware = any(item.get("malware_family") or item.get("family") for item in attribution)
    # Only publisher metadata attributed to this exact hash counts. Neither a
    # Windows build/product nor the top-level process-name publisher counts.
    microsoft = bool(publishers) and all(microsoft_publisher(p) for p in publishers) and not malware
    return {"sha256": digest, "publishers": sorted(publishers),
            "microsoft": microsoft, "resolved_via": attribution}


def lookup(digest, api_key):
    digest = valid_hash(digest)
    request = Request(API_URL + digest, headers={
        "Accept": "application/json", "Authorization": "Bearer " + api_key,
        "User-Agent": "LotL-Detection",
    })
    for attempt in range(3):
        try:
            with urlopen(request, timeout=30) as stream:
                record = json.load(stream)
            break
        except HTTPError as error:
            if error.code == 404:
                try:
                    details = json.load(error).get("error", {})
                except (ValueError, AttributeError):
                    raise RuntimeError("EchoTrail returned an invalid HTTP 404 response") from None
                if details.get("code") == "not_found" and str(details.get("name", "")).lower() == digest:
                    return None
                raise RuntimeError("EchoTrail HTTP 404 did not identify the requested hash; check the API route")
            # Authentication, tier and quota errors must never become misses.
            if error.code not in {500, 502, 503, 504} or attempt == 2:
                raise RuntimeError(f"EchoTrail HTTP {error.code}; check API access/quota and retry") from None
        except OSError:
            if attempt == 2:
                raise
        print('EchoTrail temporary network/server error; retrying', flush=True)
        time.sleep(6.1 * (attempt + 1))
    record_info(digest, record)
    return record


def update_cache(digests, output, max_requests=50):
    """Cache original replies; pace requests to the documented free-tier limit."""
    output = Path(output)
    cache = json.loads(output.read_text(encoding="utf-8")) if output.exists() else {}
    pending = sorted({valid_hash(d) for d in digests} - cache.keys())
    if not pending or max_requests <= 0:
        return cache
    api_key = os.environ.get("ECHOTRAIL_API_KEY", "").strip()
    if not api_key:
        print(f"EchoTrail skipped: no ECHOTRAIL_API_KEY ({len(pending)} uncached hashes)", flush=True)
        return cache
    output.parent.mkdir(parents=True, exist_ok=True)
    completed = 0
    try:
        for digest in pending[:max_requests]:
            if completed:
                time.sleep(6.1)
            cache[digest] = lookup(digest, api_key)
            completed += 1
            print(f"EchoTrail queried {completed}/{min(len(pending), max_requests)} hashes", flush=True)
    finally:
        if completed:
            with NamedTemporaryFile(dir=output.parent, prefix=output.name + ".", suffix=".part", delete=False) as stream:
                temporary = Path(stream.name)
            try:
                temporary.write_text(json.dumps(cache, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
                temporary.replace(output)
            finally:
                temporary.unlink(missing_ok=True)
    if len(pending) > completed:
        print(f"EchoTrail: {len(pending) - completed} hashes remain; rerun to continue", flush=True)
    return cache
