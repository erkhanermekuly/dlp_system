-- Official acts about incidents (the journal of documents): every act gets a registration number within its year
-- («ИБ-2026/000001»), is kept exactly as it was issued (encrypted with the key of the evidence) with its SHA-256, so a
-- printed or mailed copy can be checked against the journal, and records to whom it was mailed and how that ended.
CREATE TABLE incident_documents (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	number VARCHAR(40) NOT NULL UNIQUE,
	year INTEGER NOT NULL,
	sequence INTEGER NOT NULL,
	incident_id VARCHAR(36) NOT NULL,
	kind VARCHAR(30) NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	size INTEGER NOT NULL,
	encrypted TEXT NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	created_by VARCHAR(100) NOT NULL,
	mailed_to TEXT NOT NULL,
	-- «queued», «sent», «failed», «not_configured» (no mail server or nobody to write to), «off» (not to be mailed)
	mail_status VARCHAR(20) NOT NULL,
	mail_error TEXT NOT NULL,
	mailed_at VARCHAR(40) NOT NULL
);
CREATE UNIQUE INDEX ux_incident_documents_sequence ON incident_documents (year, sequence);
CREATE INDEX ix_incident_documents_incident ON incident_documents (incident_id, created_at);
CREATE INDEX ix_incident_documents_sha256 ON incident_documents (sha256);
