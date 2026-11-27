-- A file may also be taken out of a folder a client of cloud storage keeps in step with the cloud: which client it was
-- («onedrive», «dropbox»…), as the agent names it. Empty for a file taken off a removable medium.
ALTER TABLE quarantine_items ADD COLUMN cloud_provider VARCHAR(40) NOT NULL DEFAULT '';
