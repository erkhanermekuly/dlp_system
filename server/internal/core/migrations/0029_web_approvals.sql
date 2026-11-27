-- Approval of what a person sends through a browser (PL-04 for the channel «web»). A rule in the mode «approval» holds
-- the file or the text: it does not leave the browser, and the person may ask the security officer to let it through.
-- A line here is such a request: what was held (named by the hash of its content — the content itself never reaches
-- the server), where it was going, which rules held it, what the person wrote. The officer approves it for a time or
-- rejects it; an approval travels to the agent of that computer with the policies, and the same content sent to the
-- same site then passes until the term ends.
CREATE TABLE web_approvals (
	id VARCHAR(36) NOT NULL PRIMARY KEY,
	endpoint_id VARCHAR(36) NOT NULL REFERENCES endpoints (id),
	event_id VARCHAR(64) NOT NULL,
	username VARCHAR(200) NOT NULL,
	kind VARCHAR(20) NOT NULL,
	name VARCHAR(300) NOT NULL,
	site VARCHAR(255) NOT NULL,
	sha256 VARCHAR(64) NOT NULL,
	size BIGINT NOT NULL,
	policies TEXT NOT NULL,
	findings TEXT NOT NULL,
	reference VARCHAR(40) NOT NULL,
	justification TEXT NOT NULL,
	status VARCHAR(20) NOT NULL,
	created_at VARCHAR(40) NOT NULL,
	decided_by VARCHAR(100) NOT NULL,
	decided_at VARCHAR(40) NOT NULL,
	comment TEXT NOT NULL,
	valid_until VARCHAR(40) NOT NULL,
	used_at VARCHAR(40) NOT NULL,
	uses INTEGER NOT NULL
);
CREATE INDEX ix_web_approvals_endpoint ON web_approvals (endpoint_id, status);
CREATE INDEX ix_web_approvals_status ON web_approvals (status, created_at);
