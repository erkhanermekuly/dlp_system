-- AC-06: the audit records without a seal because they were written before the chain existed (release v0.1, before
-- revision 0002 of the Python server made the seals). Every writer since seals a record in the transaction that
-- writes it (core.SignedAudit, signed_audit of release 0.5.0), and the server refuses a database older than 0.5.0, so
-- this set is closed: it is taken once, here. An unsealed record outside it was put in past the server or lost its
-- seal, and the integrity check reports it.
CREATE TABLE audit_legacy (
	audit_id VARCHAR(36) NOT NULL PRIMARY KEY
);
INSERT INTO audit_legacy (audit_id) SELECT a.id FROM audit_log a WHERE NOT EXISTS (SELECT 1 FROM audit_seals s WHERE s.audit_id = a.id);
