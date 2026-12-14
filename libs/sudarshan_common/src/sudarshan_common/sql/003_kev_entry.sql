-- specs/01-sensor-mesh.md §Tables, copied verbatim and made idempotent (PROP-008):
--   CREATE TABLE kev_entry (cve_id text PRIMARY KEY, vendor_project text, product text,
--     vulnerability_name text, date_added date, due_date date,
--     known_ransomware_campaign_use text, short_description text, cwes text[],
--     added_at timestamptz, updated_at timestamptz);
--
-- CISA KEV is not a `Collector` (SM-1, PROP-008): its entries have no package/ecosystem,
-- so they cannot become a `RawReport`. This is a side list of exploited CVEs instead,
-- consulted by alias when SM-5's dedup worker (P1-5) builds or updates a
-- `CanonicalEvent`. `added_at` is set once, on first insert, and never touched again;
-- `updated_at` moves on every re-poll that still finds the CVE in the catalog, so P1-5
-- can tell "first seen" from "last confirmed still listed" (Rudra's instruction, P1-4
-- task log §7).
CREATE TABLE IF NOT EXISTS kev_entry (
    cve_id                         text PRIMARY KEY,
    vendor_project                 text NOT NULL,
    product                        text NOT NULL,
    vulnerability_name             text NOT NULL,
    date_added                     date NOT NULL,
    due_date                       date NOT NULL,
    known_ransomware_campaign_use  text NOT NULL,
    short_description              text NOT NULL,
    cwes                           text[] NOT NULL DEFAULT '{}',
    added_at                       timestamptz NOT NULL DEFAULT now(),
    updated_at                     timestamptz NOT NULL DEFAULT now()
);
