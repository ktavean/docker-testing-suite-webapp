# `services/nvd_scanner.py`

The fallback CVE scanner — invoked only when OSV.dev is unreachable.
NVD (National Vulnerability Database) is run by NIST and offers the
authoritative US-government CVE feed, but its only general-purpose
search mechanism is by keyword, which produces a lot of noise. To get
useful results we maintain `CPE_MAP`, a hand-curated dictionary mapping
~100 package names to CPE 2.3 (Common Platform Enumeration) product
identifiers. CPE-based queries return only vulnerabilities affecting
that specific product. For any package not in the map we fall back to
keyword search and surface the lower-confidence findings anyway,
because some signal is better than none. Each scan logs whether it
went the CPE or keyword route, both per-package and as a final summary.
nvdlib (the official Python client) is async-unaware and uses requests
internally; we accept that and run it directly on the event loop —
unlike `osv_scanner.py` it's already designed with a delay parameter
to respect the API's rate limit.

## Algorithm — CPE lookup with keyword fallback

```python
for pkg in packages:
    name = pkg["name"]
    cpe = CPE_MAP.get(name.lower())

    kwargs = dict(base_kwargs)
    if cpe:
        kwargs["cpeName"] = cpe
        kwargs["isVulnerable"] = True
        cpe_hits += 1
    else:
        kwargs["keywordSearch"] = name
        keyword_hits += 1

    try:
        results = list(nvdlib.searchCVE(**kwargs))
    except Exception as exc:
        ...
```

**The pattern.** Lookup with graceful degradation:

1. Check the curated mapping (`CPE_MAP`) for an exact match.
2. If found → query NVD with `cpeName=<cpe>` and `isVulnerable=true`,
   which returns only the precise product's CVEs.
3. If not found → fall back to keyword search, which returns anything
   matching the term in title/description.
4. Either way, filter the results to CRITICAL/HIGH only and surface
   the first 3 (plus a "+ N more" line if there were extra).

**Why CPE matters.** CPE is a formal naming scheme: each known product
has a string like `cpe:2.3:a:nginx:nginx:1.27.0:*:*:*:*:*:*:*`. Querying
by CPE means NVD checks the structured "affected products" field of
each CVE, which was filled in by an actual analyst. Keyword search just
greps the unstructured CVE description for the term — so searching for
"git" returns CVEs in literally hundreds of unrelated products that
mention git anywhere. Pre-mapping the top ~100 packages to their CPEs
eliminates this noise where it matters most.

**The trade-off.** A curated map is maintenance debt — every new
package we want to track needs a new entry. We accept this because:

1. **The long tail of obscure packages doesn't change often.** Most
   Dockerfiles install from a small set of common packages
   (`curl`, `openssl`, `nginx`, language runtimes, etc.). 100 entries
   cover most real-world content.
2. **Keyword fallback is graceful.** Unknown packages still produce
   findings — just lower-confidence ones. The user sees the `via keyword`
   tag in the message so they know to verify.
3. **OSV is the primary anyway.** This whole module only runs when OSV
   is down, which is rare. Imperfect CVE detection during an outage
   beats zero CVE detection.

**Rate limiting.** Without an API key, NVD allows 5 requests per 30
seconds; with a key (free, easy to register), 50 per 30 seconds. We
respect this with `delay=0.6` when a key is present (gives 50 RPS with
margin). Without a key, nvdlib's own default delay applies. The
`NVD_API_KEY` env var is checked at scan time so users can drop one in
without restarting the app.
