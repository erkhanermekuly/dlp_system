-- The account of every user name stored with events, in the form of AccountName: «DOMAIN\user», «user@domain» and
-- «user» are one account, in lower case. The user filter of the events and the hiding of restricted accounts (DT-05)
-- compare these accounts. The server folds the case of every alphabet; SQLite, and PostgreSQL in the C locale, fold
-- only Latin letters, so «PC01\Айгерим» was never found as «айгерим». The server adds the user names of the events
-- stored before in this migration, and every new one as its first event is stored.
CREATE TABLE event_accounts (
	username VARCHAR(200) NOT NULL PRIMARY KEY,
	account VARCHAR(200) NOT NULL
);
CREATE INDEX ix_event_accounts_account ON event_accounts (account);
