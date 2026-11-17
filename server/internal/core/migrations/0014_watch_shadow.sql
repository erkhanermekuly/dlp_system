-- Copies of the files that left by a controlled channel while a person was under special control (ТЗ 2.1, WT-04):
-- written to a removable medium (channel usb) or sent to a site (channel web). The copy itself is sealed in the
-- storage of the recordings (storage_key, folder of the order) and deleted with the recordings of the order. size: the
-- size of the file; stored: what was kept (at most 25 MiB); truncated: the copy is the beginning of the file.
CREATE TABLE watch_shadow_copies (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	order_id VARCHAR(36) NOT NULL REFERENCES watch_orders (id),
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	username VARCHAR(200) NOT NULL,
	at VARCHAR(40) NOT NULL,
	channel VARCHAR(10) NOT NULL,
	filename VARCHAR(260) NOT NULL,
	destination VARCHAR(300) NOT NULL,
	size BIGINT NOT NULL,
	stored BIGINT NOT NULL,
	truncated BOOLEAN NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	storage_key VARCHAR(300) NOT NULL
);
CREATE INDEX ix_watch_shadow_copies_order ON watch_shadow_copies (order_id, at);
