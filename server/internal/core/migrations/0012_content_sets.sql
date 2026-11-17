-- Reference documents and exports of exact data (ТЗ 2.1, CI-06 and CI-07). A row keeps no word of what it was made
-- from: data holds base64 of 8-byte hashes — of the sampled shingles of a reference document (kind fingerprint), or
-- the keyed hashes of the values of an export, row by row, made in the browser of the officer (kind edm). settings:
-- for an export, its columns ({name, type}) and how many values of one row must be found together; for a reference
-- document, the name and type of the file it was made from. items: hashes of a document, rows of an export.
CREATE TABLE content_sets (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	kind VARCHAR(20) NOT NULL,
	name VARCHAR(200) NOT NULL,
	description VARCHAR(2000) NOT NULL,
	settings TEXT NOT NULL,
	data TEXT NOT NULL,
	items BIGINT NOT NULL,
	status VARCHAR(20) NOT NULL,
	created_by VARCHAR(200) NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	updated_at VARCHAR(40) NOT NULL
);
CREATE INDEX ix_content_sets_status ON content_sets (status, kind);
