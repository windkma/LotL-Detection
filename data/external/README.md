# External knowledge bases

All downloaded catalogs and cached API replies live in this directory.
These are the available snapshots, not a complete mirror of the global NSRL
or CIRCL service. NSRL is accessed through CIRCL; no standalone full RDS is
installed. A manufacturer code alone does not establish Microsoft authorship.

| File | Purpose |
| --- | --- |
| `binary_metadata.json` | Exact SHA256 publisher and original-filename observations, including the imported Nextron metadata. |
| `xcyclopedia.json` | Downloaded xCyclopedia snapshot; exact hashes and observed signature facts, plus executable help text. |
| `winbindex.json.gz` | Downloaded offline EXE snapshot: 101,388 hashes from 1,605 filenames. |
| `hashlookup.json` | Original CIRCL JSON replies, including NSRL package records; `null` means a cached HTTP 404. |
| `echotrail.json` | Original EchoTrail hash-attribution responses; `null` means a cached HTTP 404. Requires an API key for new queries. |
| `documentation.json` | Curated command-line switch documentation. |
| `lots_domains.json` | Potentially abused trusted hosting domains. |
| `filesec_extensions.json` | File extension reference list. |

## Automatic lookup in step 02

```powershell
python -B scripts/02_extract_features.py --input data/raw/nextron_pairs.csv.gz --output data/processed/train/nextron.csv.gz --extractor models/nextron_features.joblib
```

1. Read child and parent SHA256 values, deduplicating repeated hashes.
2. Look for exact matches in binary metadata/xCyclopedia, Winbindex and the local
   CIRCL/EchoTrail caches. All available evidence stays separate. Any local hit avoids an
   unnecessary API call, even when it does not establish Microsoft identity.
3. Send only remaining hashes to the CIRCL SHA256 API. Cache the original
   response in `hashlookup.json`, then use the new facts during feature creation.
   File content, commands and paths are not sent.
4. Keep HTTP 404 responses as `null`. A missing hash remains unknown. API errors
   are not cached as misses: successful responses are saved, the feature export
   stops with an error, and rerunning step 02 retries the failed hashes.
5. If Microsoft identity is still unknown (and no other manufacturer is explicitly
   identified), optionally query EchoTrail with `ECHOTRAIL_API_KEY`. Cache the
   original response in `echotrail.json`. An exact `requested_hash` match and a
   Microsoft publisher in `resolved_via` are required for Microsoft identity.
   A top-level process-name publisher, Windows build, product name, execution
   prevalence or familiar filename is insufficient. Conflicting publishers or
   malware-family attribution are not accepted as Microsoft evidence.

EchoTrail requests use `GET /v1/process/{SHA256}`. Only the hash is sent, never
raw logs, command lines or file contents. Requests are paced to 10/minute, with
at most 50 new requests per feature-extraction run. API key, tier and quota
errors are reported and never cached as missing files. The API key is read
from the environment and is never saved in the cache.

To refresh hash coverage across existing train/test data without training:

```powershell
python -B scripts/05_lookup_hashes.py --echotrail-login --echotrail-limit 50
```

The prompt hides the key and keeps it only in the current Python process.
Use `--input` to select pair datasets or directories, `--offline` to audit local
coverage, and rerun to continue from cached results. Default report:
`reports/hash_lookup/coverage.csv`. Numeric feature CSVs have no file hashes;
the utility reports and skips them, using their original pair datasets instead.
Dataset files, labels, feature matrices and trained models are not overwritten.

EchoTrail documents summary lookup on Free and bulk hash lookup on Team+.
See the [official API documentation](https://echotrail.io/docs/). Public process
profiles describe behavior, not verified labels for individual executions.

A cached 404 is reused until its entry is removed from `hashlookup.json`.
No request is sent for a hash without a SHA256 value. Use `--offline` to use only
local evidence. The separate Winbindex and CIRCL command-line modules were removed;
no preliminary lookup command is needed.

For a single offline lookup in Python:

```python
from src.enricher import ReferenceDatabase

references = ReferenceDatabase("data/external")
print(references.lookup_hash("<SHA256>"))
```

## Hash identity and model state

Microsoft identity requires an exact hash match plus an approved source:
Winbindex EXE metadata, a Microsoft publisher in binary metadata/xCyclopedia,
or NSRL manufacturer evidence: a recognized Microsoft manufacturer name or
manufacturer code 608. Conflicting manufacturer names/codes remain unknown.
A Windows product name or RDS package ID is never sufficient, even when another
cached record maps that package to Windows. Cached responses and manufacturer
metadata inside older model snapshots are evaluated under the same current rule.
`microsoft_package_evidence` lists the matching manufacturer rules;
`manufacturer_conflict` marks contradictory metadata. A generic
NSRL or xCyclopedia hit is not sufficient. No certificate, signature-status or
raw event publisher fields are validated or required. Binary identity is not a
benign ground-truth label. Original upstream payloads are preserved as source
snapshots; only publisher identity and file metadata are used.

F26 uses the same identity evidence: it is 0 when both parent and child are
recognized as Microsoft, otherwise 1. This includes unknown hashes and does not
perform signature verification or assign a malicious ground-truth label.

With `--transform`, step 02 also checks the current local catalogs and API cache
for test file facts. It keeps the fitted corpus statistics and embeddings frozen.
Step 03 trains only the resulting 44 numeric features. Step 04 uses the saved
model snapshot; it does not perform API calls. Existing models are not silently
rewritten by a catalog update.

All file identity catalogs can be copied together for offline use. Hash caches
are data, not executable programs. No binary is downloaded or executed by lookup.

## Sources

- [Strontic xCyclopedia](https://github.com/strontic/xcyclopedia)
- [Winbindex](https://github.com/m417z/winbindex), GPL-3.0; license in
  `winbindex-LICENSE.txt`. The EXE snapshot was downloaded from commit
  `cbc0269e9db38dd88d2547338417e8672b151406`. DLL/driver and ARM64-specific
  catalogs were not downloaded.
- [CIRCL Hashlookup](https://new.circl.lu/services/hashlookup/), CC-BY;
  incorporates [NIST NSRL](https://www.nist.gov/itl/csd/secure-systems-and-applications/national-software-reference-library-nsrl).
  The service reported NSRL version `2023.09.2` on 2026-11-16.
- [LOLBAS](https://lolbas-project.github.io/)
- [LOTS](https://lots-project.com/)
- [FileSec](https://filesec.io/)
