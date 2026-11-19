-- DT-05: a person asked to restrict the processing of their data. While the restriction holds, their events and closed
-- incidents leave the search, the lists and the exports of the console; the events of their open incidents stay.
CREATE TABLE processing_restrictions (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	account VARCHAR(200) NOT NULL,
	basis VARCHAR(1000) NOT NULL,
	restricted_by VARCHAR(200) NOT NULL,
	restricted_at VARCHAR(40) NOT NULL,
	lifted_by VARCHAR(200) NOT NULL DEFAULT '',
	lifted_at VARCHAR(40) NOT NULL DEFAULT '',
	lift_reason VARCHAR(1000) NOT NULL DEFAULT ''
);
CREATE INDEX processing_restrictions_account ON processing_restrictions (account);
