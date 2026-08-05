-- Invariants from the design's appendix, expressed as constraint tests against
-- a live Postgres. Every block must produce the stated result; ON_ERROR_STOP
-- is deliberately off so that expected failures can be observed rather than
-- aborting the script.
--
-- Run with: make db-verify

\set ON_ERROR_STOP off
\pset pager off

\echo '--- 1. no PAN ever receives two tokens ---'
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0102030405060708090a0b0c', '\x1111111111111111', 1);

-- Expect: ERROR, duplicate key. This is the backstop behind the intra-batch
-- dedupe, not a substitute for it.
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0102030405060708090a0b0c', '\x2222222222222222', 1);

\echo '--- 2. concurrent assignment resolves without error (section 5) ---'
-- Expect: 0 rows. An empty return is the signal to re-select the existing
-- token, which is how two workers racing on the same new PAN converge.
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0102030405060708090a0b0c', '\x3333333333333333', 2)
ON CONFLICT (pan_hmac) DO NOTHING
RETURNING token;

-- Expect: 1 row, the token from the first insert.
SELECT token FROM pan_index WHERE pan_hmac = '\x0102030405060708090a0b0c';

\echo '--- 3. a genuinely new PAN is assigned in one round trip ---'
-- Expect: 1 row.
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0f0e0d0c0b0a09080706050f', '\x4444444444444444', 2)
ON CONFLICT (pan_hmac) DO NOTHING
RETURNING token;

\echo '--- 4. no token is ever assigned to two PANs ---'
INSERT INTO vault (token, pan_ct, dek_version)
VALUES ('\x1111111111111111', '\x0102030405060708090a0b0c0d0e0f101112131415161718191a', 1);

-- Expect: ERROR, duplicate key on the vault primary key. This is the global
-- UNIQUE(token) backstop; it lives here because token is this table's
-- partition key.
INSERT INTO vault (token, pan_ct, dek_version)
VALUES ('\x1111111111111111', '\x1a191817161514131211100f0e0d0c0b0a09080706050403020a', 1);

\echo '--- 5. malformed values are rejected at the column ---'
-- Expect: ERROR on each. A short pan_hmac means a truncation bug upstream; a
-- short pan_ct means a packing bug. Neither should reach a shard.
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0102', '\x5555555555555555', 3);

INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x0a0b0c0d0e0f101112131415', '\x55', 3);

INSERT INTO vault (token, pan_ct, dek_version)
VALUES ('\x6666666666666666', '\x0102', 1);

\echo '--- 6. the reserved zero token is rejected ---'
-- Expect: ERROR. The zero token is the "no token" sentinel throughout the Go
-- code; a real one in the database would make every miss ambiguous.
INSERT INTO pan_index (pan_hmac, token, batch_id)
VALUES ('\x1a1b1c1d1e1f202122232425', '\x0000000000000000', 3);

\echo '--- 7. token_id is monotonic and drives the delta watermark ---'
-- Expect: true. The delta is rebuilt with "WHERE token_id > W", so a
-- non-monotonic or reused token_id silently loses mappings.
SELECT count(*) = count(DISTINCT token_id) AS token_ids_are_unique FROM pan_index;

-- Expect: 1 row, token_id = 0 from the initial insert.
SELECT token_id AS watermark FROM delta_watermark;

\echo '--- 8. partition pruning works on a range scan ---'
-- Expect: a plan touching one partition, not 64. This is what makes the merge
-- scan in section 5 cheap.
EXPLAIN (COSTS OFF)
SELECT token FROM pan_index
WHERE pan_hmac >= '\x000000000000000000000000'
  AND pan_hmac <  '\x010000000000000000000000';

\echo '--- summary ---'
SELECT
    (SELECT count(*) FROM pan_index) AS pan_index_rows,
    (SELECT count(*) FROM vault)     AS vault_rows;
