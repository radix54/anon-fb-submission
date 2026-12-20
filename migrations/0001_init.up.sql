-- Schema submissions is owned by submit_svc. No column here holds a time,
-- and ids are random UUIDv4 (never v7), so arrival order is not stored (SR9).
-- tally-worker inserts the wrapped k_eph when it opens a round and deletes it
-- at close (D11). submission-service only reads it.
CREATE TABLE submissions.round_keys (
    rid            uuid  PRIMARY KEY,
    nonce          bytea NOT NULL,
    k_eph_wrapped  bytea NOT NULL
);

CREATE TABLE submissions.staging (
    rid           uuid  NOT NULL,
    rec_id        uuid  PRIMARY KEY,
    stage_digest  bytea NOT NULL UNIQUE, -- HMAC-SHA3-256 under k_eph
    nonce         bytea NOT NULL,
    blob          bytea NOT NULL
);

CREATE TABLE submissions.published_feedback (
    rid      uuid    NOT NULL,
    pos      integer NOT NULL,
    c        bytea   NOT NULL,
    sigma    bytea   NOT NULL,
    receipt  bytea   NOT NULL,
    PRIMARY KEY (rid, pos)
);

GRANT ALL ON submissions.round_keys, submissions.staging, submissions.published_feedback TO tally_svc;
GRANT SELECT ON submissions.staging, submissions.published_feedback TO public_reader; -- D14
GRANT SELECT ON submissions.published_feedback TO round_svc;
