package core

// Rows of the database. Field tags name the columns; timestamps are UTC text as produced by Now.

type User struct {
	ID          string `db:"id"`
	Username    string `db:"username"`
	Name        string `db:"name"`
	Password    string `db:"password"`
	Role        string `db:"role"`
	Department  string `db:"department"`
	Enabled     bool   `db:"enabled"`
	Failures    int    `db:"failures"`
	LockedUntil int64  `db:"locked_until"`
	MFASecret   string `db:"mfa_secret"`
	MFAEnabled  bool   `db:"mfa_enabled"`
	LastTOTP    int64  `db:"last_totp"`
	Source      string `db:"source"`      // "local" ("" in rows of old releases), "directory" or "sso"
	ExternalDN  string `db:"external_dn"` // the distinguished name of a directory account; issuer#subject of an SSO one
	// Emergency: the local account kept for when sign-in through the directory fails; whatever it does is told to
	// the head of information security at once (PV-06).
	Emergency bool `db:"emergency"`
	// APIPermissions: the rights of the token of an external system this user stands for (IG-03); not stored.
	APIPermissions []string
}

// FromDirectory tells whether the account's password is checked by the university directory.
func (u *User) FromDirectory() bool { return u.Source == "directory" }

// FromSSO tells whether the account signs in through the identity provider (Keycloak or another OpenID Connect one).
func (u *User) FromSSO() bool { return u.Source == "sso" }

// SourceName is the source of the account as the API shows it.
func (u *User) SourceName() string {
	if u.Source == "" {
		return "local"
	}
	return u.Source
}

type LoginSession struct {
	TokenHash string `db:"token_hash"`
	UserID    string `db:"user_id"`
	Created   int64  `db:"created"`
	LastSeen  int64  `db:"last_seen"`
	IDToken   string `db:"id_token"`  // of an SSO session: the hint that ends the provider's session at logout
	Confirmed int64  `db:"confirmed"` // when the password was last entered in this session (sign-in or confirmation)
}

// Enrollment is a token that registers computers: one by default (AG-02), up to MaxUses for a package rolled out
// by group policy. Used: nothing is left of it.
type Enrollment struct {
	TokenHash  string `db:"token_hash"`
	Department string `db:"department"`
	Group      string `db:"group"`
	Expires    int64  `db:"expires"`
	Used       bool   `db:"used"`
	ID         string `db:"id"`
	MaxUses    int    `db:"max_uses"`
	Uses       int    `db:"uses"`
	CreatedAt  string `db:"created_at"`
	CreatedBy  string `db:"created_by"`
	RevokedAt  string `db:"revoked_at"`
}

type Endpoint struct {
	ID           string `db:"id"`
	Hostname     string `db:"hostname"`
	Username     string `db:"username"`
	IP           string `db:"ip"`
	OS           string `db:"os"`
	AgentVersion string `db:"agent_version"`
	Department   string `db:"department"`
	Group        string `db:"group"`
	EnrolledAt   string `db:"enrolled_at"`
	LastSeen     string `db:"last_seen"`
	Enabled      bool   `db:"enabled"`
	TokenHash    string `db:"token_hash"`
	PolicyState  JSON   `db:"policy_state"`
	BrowserState JSON   `db:"browser_extensions"`
	Capabilities JSON   `db:"capabilities"`
	UserGroups   JSON   `db:"user_groups"` // the groups of the directory of the person at the computer (PL-02)
	Registered   bool   `db:"registered"`
	UpdateState  JSON   `db:"update_state"`
	// CertSHA256 and CertExpiresAt: the client certificate of the agent (mutual TLS, AG-03); empty before the first.
	CertSHA256    string `db:"cert_sha256"`
	CertExpiresAt string `db:"cert_expires_at"`
	// The deadline of a pending removal command and the time an agent claimed the latest command.
	UninstallAllowedUntil string `db:"uninstall_allowed_until"`
	UninstallClaimedAt    string `db:"uninstall_claimed_at"`
	// The latest event the agent itself sent: its type, its own time and when the server received it (see Ingest).
	LastEventType       string `db:"last_event_type"`
	LastEventAt         string `db:"last_event_at"`
	LastEventReceived   string `db:"last_event_received"`
	LastAgentContactAt  string `db:"last_agent_contact_at"`
	LastAgentRejectedAt string `db:"last_agent_rejected_at"`
	// RemovalOnly: the registration is not in force and the agent is admitted for its ordered removal alone. Filled by
	// CurrentAgent, not a column.
	RemovalOnly bool
	// ProtectionIncident: an incident of self-protection of the computer is open. Filled by LoadEndpoints, not a column.
	ProtectionIncident bool
	// Groups holds the memberships (sorted). Filled by LoadEndpoint / LoadEndpoints, not a column.
	Groups []string
}

// GroupNames is every group of the device; the primary label alone for a device without memberships.
func (e *Endpoint) GroupNames() []string {
	if len(e.Groups) > 0 {
		return e.Groups
	}
	if e.Group != "" {
		return []string{e.Group}
	}
	return []string{}
}

// InGroup reports whether the device belongs to the group.
func (e *Endpoint) InGroup(name string) bool {
	for _, group := range e.GroupNames() {
		if group == name {
			return true
		}
	}
	return false
}

type Policy struct {
	ID        string `db:"id"`
	Name      string `db:"name"`
	Status    string `db:"status"`
	Version   int    `db:"version"`
	Config    JSON   `db:"config"`
	UpdatedAt string `db:"updated_at"`
}

type PolicyVersion struct {
	ID        string `db:"id"`
	PolicyID  string `db:"policy_id"`
	Version   int    `db:"version"`
	Config    JSON   `db:"config"`
	Author    string `db:"author"`
	CreatedAt string `db:"created_at"`
}

type Event struct {
	ID         string `db:"id"`
	EndpointID string `db:"endpoint_id"`
	EventType  string `db:"event_type"`
	OccurredAt string `db:"occurred_at"`
	ReceivedAt string `db:"received_at"`
	Username   string `db:"username"`
	Severity   string `db:"severity"`
	Outcome    string `db:"outcome"`
	Details    JSON   `db:"details"`
	Matches    JSON   `db:"matches"`
	// Held: linked to an incident, so kept past the retention of events (on PostgreSQL in a partition of its own).
	Held bool `db:"held"`
}

type Incident struct {
	ID         string `db:"id"`
	Number     string `db:"number"`
	Title      string `db:"title"`
	EndpointID string `db:"endpoint_id"`
	PolicyID   string `db:"policy_id"`
	Severity   string `db:"severity"`
	Status     string `db:"status"`
	Assignee   string `db:"assignee"`
	CreatedAt  string `db:"created_at"`
	UpdatedAt  string `db:"updated_at"`
	Resolution string `db:"resolution"`
	EventIDs   JSON   `db:"event_ids"`
	History    JSON   `db:"history"`
	// Username: the account (as AccountName reads it) whose events the incident gathers (IN-02); empty when the
	// events named nobody, then they are gathered per computer.
	Username string `db:"username"`
}

type Audit struct {
	ID        string `db:"id"`
	CreatedAt string `db:"created_at"`
	Actor     string `db:"actor"`
	Action    string `db:"action"`
	Target    string `db:"target"`
	Details   JSON   `db:"details"`
}

type AuditSeal struct {
	Sequence  int64  `db:"sequence"`
	AuditID   string `db:"audit_id"`
	Previous  string `db:"previous"`
	Signature string `db:"signature"`
}

type Publication struct {
	PolicyID    string `db:"policy_id"`
	Version     int    `db:"version"`
	Config      JSON   `db:"config"`
	Enabled     bool   `db:"enabled"`
	PublishedAt string `db:"published_at"`
	Author      string `db:"author"`
}

type TrustedDevice struct {
	ID         string `db:"id"`
	Serial     string `db:"serial"`
	Name       string `db:"name"`
	Department string `db:"department"`
	ExpiresAt  string `db:"expires_at"`
	ApprovedBy string `db:"approved_by"`
	Reason     string `db:"reason"`
	Enabled    bool   `db:"enabled"`
	Group      string `db:"group"`
}

type Approval struct {
	ID         string `db:"id"`
	Serial     string `db:"serial"`
	Department string `db:"department"`
	Reason     string `db:"reason"`
	Requester  string `db:"requester"`
	Status     string `db:"status"`
	CreatedAt  string `db:"created_at"`
	ExpiresAt  string `db:"expires_at"`
	Decision   JSON   `db:"decision"`
	EndpointID string `db:"endpoint_id"` // the computer the request came from; "" for a request made in the console
	Details    JSON   `db:"details"`     // what is known of the medium: model, host name
}

type Evidence struct {
	ID         string `db:"id"`
	IncidentID string `db:"incident_id"`
	Filename   string `db:"filename"`
	SHA256     string `db:"sha256"`
	Size       int64  `db:"size"`
	Encrypted  []byte `db:"encrypted"`
	CreatedAt  string `db:"created_at"`
	Author     string `db:"author"`
	LegalHold  bool   `db:"legal_hold"`
}

type Notification struct {
	ID         string `db:"id"`
	IncidentID string `db:"incident_id"`
	Title      string `db:"title"`
	Severity   string `db:"severity"`
	CreatedAt  string `db:"created_at"`
}

type NotificationRead struct {
	UserID         string `db:"user_id"`
	NotificationID string `db:"notification_id"`
}

type Integration struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	Channel     string `db:"channel"`
	TokenHash   string `db:"token_hash"`
	EndpointIDs JSON   `db:"endpoint_ids"`
	Enabled     bool   `db:"enabled"`
	CreatedAt   string `db:"created_at"`
}

type Setting struct {
	Key   string `db:"key"`
	Value JSON   `db:"value"`
}

type UserSecurity struct {
	UserID             string `db:"user_id"`
	RecoveryHashes     JSON   `db:"recovery_hashes"`
	MustChangePassword bool   `db:"must_change_password"`
}

type AgentRelease struct {
	ID        string `db:"id"`
	Version   string `db:"version"`
	SHA256    string `db:"sha256"`
	Manifest  JSON   `db:"manifest"`
	Signature string `db:"signature"`
	Package   []byte `db:"package"`
	Enabled   bool   `db:"enabled"`
	// Groups: the device groups the release is offered to (a list of names); empty for every computer.
	Groups JSON `db:"rollout_groups"`
	// FailureThreshold: so many computers with a failed or rolled back update stop the rollout.
	FailureThreshold int `db:"failure_threshold"`
	// PausedAt: when the server stopped the rollout by itself; empty otherwise.
	PausedAt string `db:"paused_at"`
}

// UpdateReport is what became of a release on a computer: the outcome its agent reported last.
type UpdateReport struct {
	ReleaseID  string `db:"release_id"`
	EndpointID string `db:"endpoint_id"`
	Status     string `db:"status"`
	Message    string `db:"message"`
	ReportedAt string `db:"reported_at"`
}

type EnforcementTest struct {
	ID           string `db:"id"`
	EndpointID   string `db:"endpoint_id"`
	Mechanism    string `db:"mechanism"`
	OS           string `db:"os"`
	AgentVersion string `db:"agent_version"`
	TestedAt     string `db:"tested_at"`
	ExpiresAt    string `db:"expires_at"`
	Tester       string `db:"tester"`
	EvidenceID   string `db:"evidence_id"`
	Notes        string `db:"notes"`
}

type PolicyReview struct {
	ID         string `db:"id"`
	PolicyID   string `db:"policy_id"`
	Version    int    `db:"version"`
	Reviewer   string `db:"reviewer"`
	Comment    string `db:"comment"`
	ReviewedAt string `db:"reviewed_at"`
}

type EnrollmentReceipt struct {
	TokenHash  string `db:"token_hash"`
	EndpointID string `db:"endpoint_id"`
	Expires    int64  `db:"expires"`
}

type OperationalAlert struct {
	ID         string  `db:"id"`
	Key        string  `db:"key"`
	Kind       string  `db:"kind"`
	Severity   string  `db:"severity"`
	Title      string  `db:"title"`
	EndpointID *string `db:"endpoint_id"`
	IncidentID *string `db:"incident_id"`
	Status     string  `db:"status"`
	FirstSeen  string  `db:"first_seen"`
	LastSeen   string  `db:"last_seen"`
	ResolvedAt *string `db:"resolved_at"`
	Episodes   int     `db:"episodes"`
	Details    JSON    `db:"details"`
	History    JSON    `db:"history"`
}

type BackupRun struct {
	ID           string `db:"id"`
	Kind         string `db:"kind"`
	Status       string `db:"status"`
	OccurredAt   string `db:"occurred_at"`
	ReceivedAt   string `db:"received_at"`
	ArchiveName  string `db:"archive_name"`
	SHA256       string `db:"sha256"`
	Size         int64  `db:"size"`
	Verification string `db:"verification"`
}

type Department struct {
	ID        string `db:"id"`
	Name      string `db:"name"`
	CreatedAt string `db:"created_at"`
}

type Role struct {
	ID   string `db:"id"`
	Name string `db:"name"`
}

type PermissionRow struct {
	ID   string `db:"id"`
	Name string `db:"name"`
}

type EndpointGroup struct {
	ID          string `db:"id"`
	Name        string `db:"name"`
	Description string `db:"description"`
	CreatedAt   string `db:"created_at"`
}

type DeviceInventory struct {
	ID          string `db:"id"`
	EndpointID  string `db:"endpoint_id"`
	Identity    string `db:"identity"`
	Serial      string `db:"serial"`
	Model       string `db:"model"`
	Vendor      string `db:"vendor"`
	PnpDeviceID string `db:"pnp_device_id"`
	DeviceType  string `db:"device_type"`
	FirstSeen   string `db:"first_seen"`
	LastSeen    string `db:"last_seen"`
	Connections int    `db:"connections"`
	Trusted     bool   `db:"trusted"`
}

type PolicyAssignment struct {
	ID         string `db:"id"`
	PolicyID   string `db:"policy_id"`
	Version    int    `db:"version"`
	TargetType string `db:"target_type"` // all | department | group | endpoint
	Target     string `db:"target"`
	CreatedAt  string `db:"created_at"`
}

type IncidentAction struct {
	ID         string `db:"id"`
	IncidentID string `db:"incident_id"`
	At         string `db:"at"`
	Actor      string `db:"actor"`
	Status     string `db:"status"`
	Comment    string `db:"comment"`
	Resolution string `db:"resolution"`
	Assignee   string `db:"assignee"`
}

type AgentVersion struct {
	Version   string `db:"version"`
	Status    string `db:"status"` // target | observed | retired
	FirstSeen string `db:"first_seen"`
	Notes     string `db:"notes"`
}
