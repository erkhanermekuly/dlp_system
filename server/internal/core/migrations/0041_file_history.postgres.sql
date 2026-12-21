-- PostgreSQL json accepts escaped NULs but ->> fails on them even in unrelated
-- properties. Replace the escape for indexing and searching only, leaving the
-- original event untouched. See safeEventDetails.
CREATE INDEX IF NOT EXISTS ix_dlp_events_sha256 ON dlp_events
    (lower((CASE WHEN strpos(CAST(details AS TEXT), '\u0000') > 0
        THEN CAST(replace(CAST(details AS TEXT), '\u0000', '\ufffd') AS JSON) ELSE details END) ->> 'sha256'), occurred_at, id)
    WHERE length((CASE WHEN strpos(CAST(details AS TEXT), '\u0000') > 0
        THEN CAST(replace(CAST(details AS TEXT), '\u0000', '\ufffd') AS JSON) ELSE details END) ->> 'sha256')=64;
