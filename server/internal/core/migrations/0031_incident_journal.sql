-- The journal of events and incidents of the DLP system, after the form of the university («Журнал учёта событий и
-- инцидентов DLP-системы», 27.11.2026): a line per incident with its number within the year and, as the line is
-- written, what the records of the system said then — the channel and the rule, the account and its unit, the category
-- of the information, what the system did. The result of the review is told by people: «N» — the regulation was
-- broken but nothing went to third parties, «I» — an incident, the information did go to third parties (a false
-- positive is read from the state of the incident); and, for an incident with personal data, the date and the
-- outgoing number of the notification of the authorised body.
-- The line names its incident without a constraint, as the acts do: a line is written by another transaction than
-- the one that registers the incident.
CREATE TABLE incident_journal (
	incident_id VARCHAR(36) NOT NULL PRIMARY KEY,
	year INTEGER NOT NULL,
	sequence INTEGER NOT NULL,
	registered_at VARCHAR(40) NOT NULL,
	channel TEXT NOT NULL,
	policy TEXT NOT NULL,
	worker TEXT NOT NULL,
	department TEXT NOT NULL,
	category TEXT NOT NULL,
	action TEXT NOT NULL,
	code VARCHAR(1) NOT NULL,
	notice_date VARCHAR(10) NOT NULL,
	notice_number VARCHAR(100) NOT NULL,
	updated_at VARCHAR(40) NOT NULL,
	updated_by VARCHAR(100) NOT NULL
);
CREATE UNIQUE INDEX ux_incident_journal_number ON incident_journal (year, sequence);
