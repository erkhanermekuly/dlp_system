-- The journal of issued documents: every report, extract of a journal, list or notice the system hands out as a file
-- gets a registration number within its year and its series («DLP-О-2026/000004»: О — a report, Ж — an extract of a
-- journal, П — a list, С — information) and leaves a line here with the SHA-256 of the file, so a printed or mailed
-- copy can be told from a changed one. The file itself is not kept. The acts about incidents have a journal of their
-- own (incident_documents), where the act is kept too.
CREATE TABLE issued_documents (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	number VARCHAR(40) NOT NULL UNIQUE,
	series VARCHAR(4) NOT NULL,
	year INTEGER NOT NULL,
	sequence INTEGER NOT NULL,
	kind VARCHAR(60) NOT NULL,
	title VARCHAR(300) NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	size INTEGER NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	created_by VARCHAR(100) NOT NULL
);
CREATE UNIQUE INDEX ux_issued_documents_sequence ON issued_documents (year, series, sequence);
CREATE INDEX ix_issued_documents_sha256 ON issued_documents (sha256);
CREATE INDEX ix_issued_documents_created ON issued_documents (created_at);
