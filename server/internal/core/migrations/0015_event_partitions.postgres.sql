-- The table of events is partitioned by time (ТЗ 2.1, DT-01): retention drops a whole month at once instead of
-- deleting rows one by one. Events linked to an incident must outlive their month: they are «held» (held = TRUE)
-- and live in a partition of their own that retention never drops; linking an event to an incident moves it there.
--
--   dlp_events                     LIST (held)
--     dlp_events_held              held = TRUE: linked to an incident, kept as long as the investigation record
--     dlp_events_free              held = FALSE, RANGE (received_at) by month
--       dlp_events_free_YYYY_MM    one month (the server makes the coming months ahead)
--       dlp_events_free_default    anything outside the months made
--
-- received_at is written by the server in one fixed form (2026-11-17T10:00:00.000000+00:00), so the months are
-- ranges of text. A primary key of a partitioned table includes the partition keys: (id, held, received_at); the
-- event id stays unique through ix_dlp_events_id and the server, which never stores an event id twice. The link
-- from incident_events to an event is kept by the server (a foreign key cannot point into a partitioned table by
-- part of its key).
ALTER TABLE incident_events DROP CONSTRAINT IF EXISTS incident_events_event_id_fkey;
ALTER TABLE dlp_events RENAME TO dlp_events_unpartitioned;
DROP INDEX IF EXISTS ix_dlp_events_endpoint_id;
DROP INDEX IF EXISTS ix_dlp_events_event_type;
DROP INDEX IF EXISTS ix_dlp_events_occurred_at;
CREATE TABLE dlp_events (
	id VARCHAR(36) NOT NULL,
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	event_type VARCHAR(100) NOT NULL,
	occurred_at VARCHAR(40) NOT NULL,
	received_at VARCHAR(40) NOT NULL,
	username VARCHAR(200) NOT NULL,
	severity VARCHAR(20) NOT NULL,
	outcome VARCHAR(40) NOT NULL,
	details JSON NOT NULL,
	matches JSON NOT NULL,
	held BOOLEAN NOT NULL DEFAULT FALSE,
	PRIMARY KEY (id, held, received_at)
) PARTITION BY LIST (held);
CREATE TABLE dlp_events_held PARTITION OF dlp_events FOR VALUES IN (TRUE);
CREATE TABLE dlp_events_free PARTITION OF dlp_events FOR VALUES IN (FALSE) PARTITION BY RANGE (received_at);
CREATE TABLE dlp_events_free_default PARTITION OF dlp_events_free DEFAULT;
DO $$ DECLARE month DATE; last DATE; BEGIN SELECT COALESCE(date_trunc('month', min(received_at::timestamptz)), date_trunc('month', now()))::date INTO month FROM dlp_events_unpartitioned; last := (date_trunc('month', now()) + interval '2 months')::date; WHILE month <= last LOOP EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF dlp_events_free FOR VALUES FROM (%L) TO (%L)', 'dlp_events_free_' || to_char(month, 'YYYY_MM'), to_char(month, 'YYYY-MM-DD'), to_char(month + interval '1 month', 'YYYY-MM-DD')); month := (month + interval '1 month')::date; END LOOP; END $$;
INSERT INTO dlp_events (id, endpoint_id, event_type, occurred_at, received_at, username, severity, outcome, details, matches, held)
	SELECT e.id, e.endpoint_id, e.event_type, e.occurred_at, e.received_at, e.username, e.severity, e.outcome, e.details, e.matches,
		EXISTS (SELECT 1 FROM incident_events i WHERE i.event_id = e.id)
	FROM dlp_events_unpartitioned e;
DROP TABLE dlp_events_unpartitioned;
CREATE INDEX ix_dlp_events_id ON dlp_events (id);
CREATE INDEX ix_dlp_events_endpoint_id ON dlp_events (endpoint_id);
CREATE INDEX ix_dlp_events_event_type ON dlp_events (event_type);
CREATE INDEX ix_dlp_events_occurred_at ON dlp_events (occurred_at);
CREATE INDEX ix_dlp_events_received_at ON dlp_events (received_at);
-- Months are made ahead and dropped past their term by this function. It runs with the rights of the owner of the
-- schema, so the runtime role of the server (which may not create or drop tables) can keep the partitions: the next
-- three months are made; with keep_from, every month that ends before it is dropped. Returns the months dropped.
CREATE OR REPLACE FUNCTION dlp_event_partitions(keep_from TEXT) RETURNS INTEGER LANGUAGE plpgsql SECURITY DEFINER SET search_path FROM CURRENT AS $f$ DECLARE month DATE := date_trunc('month', now())::date; dropped INTEGER := 0; part RECORD; BEGIN FOR step IN 0..3 LOOP BEGIN EXECUTE format('CREATE TABLE IF NOT EXISTS %I PARTITION OF dlp_events_free FOR VALUES FROM (%L) TO (%L)', 'dlp_events_free_' || to_char(month, 'YYYY_MM'), to_char(month, 'YYYY-MM-DD'), to_char(month + interval '1 month', 'YYYY-MM-DD')); EXCEPTION WHEN others THEN RAISE NOTICE 'partition % not made: %', to_char(month, 'YYYY_MM'), SQLERRM; END; month := (month + interval '1 month')::date; END LOOP; IF keep_from IS NOT NULL AND keep_from <> '' THEN FOR part IN SELECT c.relname AS name FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent WHERE p.relname = 'dlp_events_free' AND c.relname ~ '^dlp_events_free_[0-9]{4}_[0-9]{2}$' LOOP IF to_char(to_date(substr(part.name, 17), 'YYYY_MM') + interval '1 month', 'YYYY-MM-DD') <= keep_from THEN EXECUTE format('DROP TABLE %I', part.name); dropped := dropped + 1; END IF; END LOOP; END IF; RETURN dropped; END $f$;
REVOKE ALL ON FUNCTION dlp_event_partitions(TEXT) FROM PUBLIC;
