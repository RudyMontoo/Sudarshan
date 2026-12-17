# Sudarshan — Event Model (a common language for world events)

Security flaws have CVE IDs; a domain sale, a vendor outage or a sanctions entry has no standard format. Sudarshan defines one. Every collector maps its source into `RawReport`; the dedup worker produces `CanonicalEvent`. Both are Pydantic models in `libs/sudarshan_common/models.py` (F0-8), whose JSON schemas are exported to `libs/sudarshan_common/schemas/`. That folder holds exported JSON only, never Python.

## RawReport (one source's view)

```python
class RawReport(BaseModel):
    report_id: UUID                      # our id
    source: str                          # "osv", "ghsa", "cisa_kev", "rdap", "statuspage:aws", ...
    source_id: str                       # the source's own id
    source_url: HttpUrl | None
    fetched_at: datetime
    published_at: datetime | None
    event_type: EventType                # see below
    aliases: list[str] = []              # CVE-…, GHSA-…, PYSEC-…, MAL-… (empty for non-CVE types)
    subject: Subject                     # what the event is about (typed union, below)
    severity: Severity | None            # low | medium | high | critical
    cvss: float | None
    epss: float | None                   # probability of exploitation, if known
    exploited: bool = False              # e.g. on CISA KEV
    summary: str                         # UNTRUSTED text — never used as instructions
    raw_uri: str                         # full payload in object storage
    injection_flags: list[str] = []      # set by Shield input check at ingest
    withdrawn: datetime | None = None    # OSV `withdrawn`, GHSA `withdrawn_at` (PROP-011)
```

## EventType and Subject

```python
class EventType(StrEnum):
    vulnerability = "vulnerability"          # v1
    malicious_package = "malicious_package"  # v1
    ownership_change = "ownership_change"    # v2
    maintainer_signal = "maintainer_signal"  # v2
    vendor_outage = "vendor_outage"          # v2
    regulation = "regulation"                # v3
    sanctions = "sanctions"                  # v3
    traffic_surge = "traffic_surge"          # v3

class PackageSubject(BaseModel):          # vulnerability, malicious_package, maintainer_signal
    kind: Literal["package"]
    ecosystem: Literal["pypi", "npm", "deb", "apk", "maven", "go"]
    name: str                             # normalised per ecosystem
    ranges: list[VersionRange]            # [{introduced, fixed | last_affected}]
    symbols: list[str] = []               # affected functions/classes if the advisory names them

class DomainSubject(BaseModel):           # ownership_change (domains)
    kind: Literal["domain"]
    domain: str                           # "cdn.polyfill.io"
    change: Literal["registrant", "nameservers", "expiry", "content"]

class VendorSubject(BaseModel):           # vendor_outage
    kind: Literal["vendor"]
    vendor: str                           # "aws", "crowdstrike", "stripe"
    services: list[str]                   # ["us-east-1/ec2"], ["falcon-sensor"]
    status: Literal["degraded", "outage", "resolved"]

class RegulationSubject(BaseModel):       # regulation
    kind: Literal["regulation"]
    jurisdiction: str                     # "EU", "IN", "UK", "US", "CN", "JP", "AU"
    instrument: str                       # "CRA", "NIS2", "CERT-In Directions"
    obligations: list[Obligation]         # e.g. {type: "report", clock_hours: 24, applies_to: "..."}
    effective_from: date

class SanctionsSubject(BaseModel):        # sanctions
    kind: Literal["sanctions"]
    list_name: str                        # official list identifier
    entities: list[str]
    regions: list[str] = []

Subject = Annotated[PackageSubject | DomainSubject | VendorSubject | RegulationSubject | SanctionsSubject,
                    Field(discriminator="kind")]
```

## CanonicalEvent (one real-world event)

```python
class CanonicalEvent(BaseModel):
    event_id: UUID
    version: int                          # bumps when a new report changes facts
    event_type: EventType
    subject: Subject
    aliases: list[str]
    severity: Severity | None
    epss: float | None
    exploited: bool
    trust: float                          # 0..1, combined from independent sources
    sources: list[SourceRef]              # {source, source_id, url, trust, withdrawn}
    lane: Literal["critical", "normal"]
    first_seen_at: datetime               # first public signal we saw (NFR-1 clock starts here)
    updated_at: datetime
    withdrawn: datetime | None = None     # set only once every row in `sources` is (PROP-011)
    superseded_by: UUID | None = None     # set on the retired side of a cluster merge (PROP-011)
```

## Trust scoring

| Source class | Base trust | Examples |
| --- | --- | --- |
| Official advisory DB | 0.9 | OSV, GitHub Advisories, CISA KEV, NVD |
| Official government list / regulator | 0.9 | Sanctions lists, regulator pages |
| Vendor's own status page | 0.85 | Cloud and SaaS status pages |
| Registry metadata | 0.8 | PyPI/npm maintainer and release data |
| Reputable security research | 0.7 | Vendor research blogs |
| News | 0.4 | General news sites |
| Single unknown blog/social post | 0.2 | — |

Combined trust for independent sources: `1 - Π(1 - t_i)`. Rules:
- `trust < 0.6` → event is stored and shown on the review page, but **no PR**; issue at most.
- High-impact suggestions (removing a dependency, changing infra/regions, compliance drafts) need **≥ 2 independent sources with trust ≥ 0.7** (FR-6.5).

## Lanes

`critical` if `exploited` (KEV), or `severity == critical`, or `epss ≥ 0.5`, or `event_type == malicious_package`. Else `normal`.

## Examples

**polyfill.io (ownership_change, v2)**
```json
{"event_type": "ownership_change",
 "subject": {"kind": "domain", "domain": "cdn.polyfill.io", "change": "content"},
 "severity": "high", "exploited": true, "trust": 0.97,
 "sources": [{"source": "rdap"}, {"source": "research:sansec"}, {"source": "statuspage:cdn-vendor"}]}
```
Twin match: `external_ref(domain="cdn.polyfill.io")` → `templates/base.html:12`, `emails/footer.html:4`.

**node-ipc protestware (malicious_package, v1)**
```json
{"event_type": "malicious_package",
 "subject": {"kind": "package", "ecosystem": "npm", "name": "node-ipc",
             "ranges": [{"introduced": "10.1.1", "fixed": "10.1.3"}]},
 "lane": "critical"}
```

**CrowdStrike (vendor_outage, v2)**
```json
{"event_type": "vendor_outage",
 "subject": {"kind": "vendor", "vendor": "crowdstrike", "services": ["falcon-sensor"], "status": "outage"}}
```
Twin match: `vendor_usage(vendor="crowdstrike")` in base images / DaemonSets → issue with a staged-rollout and fallback checklist.

**EU CRA (regulation, v3)**
```json
{"event_type": "regulation",
 "subject": {"kind": "regulation", "jurisdiction": "EU", "instrument": "CRA",
             "obligations": [{"type": "report", "clock_hours": 24, "applies_to": "actively exploited vulnerabilities in products sold in the EU"}],
             "effective_from": "2026-09-11"}}
```
Delivery: when a `vulnerability` with `exploited=true` affects a product tagged `markets: [EU]`, draft a 24h early-warning notice.
