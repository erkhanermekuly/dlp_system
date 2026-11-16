-- Live control (Контроль, specification 7.17/7.18 live view): the flag that a computer is kept under live
-- control. The live viewing itself keeps nothing on the server — frames pass through memory and are never
-- stored — so the only lasting state is this per-computer flag, set from the «Контроль» page. The same
-- approved-procedure requirement and the same viewing-with-reason and audit as special control apply.
CREATE TABLE controlled_endpoints (
	endpoint_id VARCHAR(36) NOT NULL PRIMARY KEY REFERENCES endpoints (id),
	comment VARCHAR(500) NOT NULL DEFAULT '',
	added_by VARCHAR(200) NOT NULL DEFAULT '',
	added_at VARCHAR(40) NOT NULL DEFAULT ''
);
