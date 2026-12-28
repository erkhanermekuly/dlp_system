// Package directory connects the platform to the university directory, Active Directory or another LDAP server
// (ТЗ 2.1): sign-in to the console with the domain password for the members of a group (AC-01, IG-01), the
// reconciliation of the computers of the directory with the registered agents (DR-04), and the privileged accounts
// of server sessions taken from directory groups (PV-01).
package directory

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"
	"sort"
	"strings"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "directory", Routes: register, Background: background})
	core.DirectorySignIn = signIn
}

const settingsKey, resultKey = "directory", "directory_sync"

// Settings of the directory. The password of the service account is kept apart, encrypted.
type Settings struct {
	Enabled          bool     `json:"enabled"`
	URL              string   `json:"url"`    // ldaps://dc.kaztbu.local:636, or ldap://…:389 (StartTLS is then required)
	Flavor           string   `json:"flavor"` // ad | ldap
	CAPEM            string   `json:"ca_pem"`
	BindDN           string   `json:"bind_dn"` // the reading service account: a DN or, in AD, a UPN
	BaseDN           string   `json:"base_dn"`
	AdminGroup       string   `json:"admin_group"`       // its members (nested too) sign in as administrators
	PrivilegedGroups []string `json:"privileged_groups"` // their members are privileged accounts of server sessions
	ComputersBase    string   `json:"computers_base"`
	SealedPassword   string   `json:"sealed_password,omitempty"`
}

func load(t *core.Tx) (*Settings, error) {
	raw, found, err := core.GetSetting(t, settingsKey)
	if err != nil || !found {
		return &Settings{Flavor: "ad"}, err
	}
	var s Settings
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, err
	}
	return &s, nil
}

func (s *Settings) password() (string, error) {
	if s.SealedPassword == "" {
		return "", errors.New("the password of the service account is not set")
	}
	key, err := core.EvidenceKey()
	if err != nil {
		return "", err
	}
	plain, err := core.Decrypt(key, []byte(s.SealedPassword))
	if err != nil {
		return "", errors.New("the stored password cannot be decrypted (was the evidence key replaced?)")
	}
	return string(plain), nil
}

func (s *Settings) public() core.M {
	groups := s.PrivilegedGroups
	if groups == nil {
		groups = []string{}
	}
	return core.M{"enabled": s.Enabled, "url": s.URL, "flavor": s.Flavor, "ca_pem": s.CAPEM, "bind_dn": s.BindDN, "base_dn": s.BaseDN,
		"admin_group": s.AdminGroup, "privileged_groups": groups, "computers_base": s.ComputersBase, "has_password": s.SealedPassword != ""}
}

func register(app *core.App) {
	app.Route("GET /api/v1/directory/settings", core.Permission("settings"), getSettings)
	app.Route("PUT /api/v1/directory/settings", core.Permission("settings"), putSettings)
	app.Route("POST /api/v1/directory/test", core.Permission("settings"), testConnection)
	app.Route("GET /api/v1/directory/sync", core.Permission("read"), lastSync)
	app.Route("POST /api/v1/directory/sync", core.Permission("settings"), syncNow)
}

func getSettings(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	return s.public(), nil
}

func putSettings(c *core.Ctx) (any, error) {
	var body struct {
		Settings
		Password *string `json:"password"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	current, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	s := body.Settings
	s.SealedPassword = current.SealedPassword
	s.URL, s.BindDN, s.BaseDN, s.AdminGroup = strings.TrimSpace(s.URL), strings.TrimSpace(s.BindDN), strings.TrimSpace(s.BaseDN), strings.TrimSpace(s.AdminGroup)
	if s.Flavor == "" {
		s.Flavor = "ad"
	}
	groups := []string{}
	for _, g := range s.PrivilegedGroups {
		if g = strings.TrimSpace(g); g != "" && !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	s.PrivilegedGroups = groups
	var v core.Check
	u, perr := url.Parse(s.URL)
	v.That(perr == nil && u.Host != "" && (u.Scheme == "ldaps" || u.Scheme == "ldap"), "url", "Адрес каталога — ldaps://контроллер:636 или ldap://контроллер:389 (тогда со StartTLS)")
	v.OneOf("flavor", s.Flavor, "ad", "ldap")
	v.Len("bind_dn", s.BindDN, 3, 500)
	v.Len("base_dn", s.BaseDN, 3, 500)
	v.Len("admin_group", s.AdminGroup, 0, 500)
	v.Len("computers_base", s.ComputersBase, 0, 500)
	v.Max("privileged_groups", len(s.PrivilegedGroups), 20)
	v.Len("ca_pem", s.CAPEM, 0, 20000)
	if body.Password != nil && *body.Password != "" {
		v.Len("password", *body.Password, 1, 500)
	}
	v.That(!s.Enabled || s.AdminGroup != "" || len(s.PrivilegedGroups) > 0 || s.ComputersBase != "" || s.BaseDN != "", "admin_group", "Укажите хотя бы группу администраторов")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if body.Password != nil && *body.Password != "" {
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		sealed, err := core.Encrypt(key, []byte(*body.Password))
		if err != nil {
			return nil, err
		}
		s.SealedPassword = string(sealed)
	}
	if s.Enabled && s.SealedPassword == "" {
		return nil, core.Invalid("password", "Укажите пароль служебной учётной записи")
	}
	if err := core.PutSetting(c.Tx, settingsKey, s); err != nil {
		return nil, err
	}
	audit := s.public()
	delete(audit, "ca_pem")
	audit["password_changed"] = body.Password != nil && *body.Password != ""
	if err := c.Audit(c.User.Username, "directory.settings_updated", "", audit); err != nil {
		return nil, err
	}
	return s.public(), nil
}

// outsideTx runs work with the request's transaction committed: the database never waits for the directory.
func outsideTx(c *core.Ctx, work func()) error {
	if err := c.Tx.Commit(); err != nil {
		return err
	}
	work()
	tx, err := c.App.DB.Begin()
	if err != nil {
		return err
	}
	c.Tx = tx
	return nil
}

func testConnection(c *core.Ctx) (any, error) {
	s, err := load(c.Tx)
	if err != nil {
		return nil, err
	}
	out := core.M{}
	if txErr := outsideTx(c, func() {
		ctx, cancel := context.WithTimeout(c.R.Context(), 30*time.Second)
		defer cancel()
		out = probe(ctx, s)
	}); txErr != nil {
		return nil, txErr
	}
	if err := c.Audit(c.User.Username, "directory.tested", "", core.M{"ok": out["ok"]}); err != nil {
		return nil, err
	}
	return out, nil
}

// probe connects, binds and counts what the settings name.
func probe(ctx context.Context, s *Settings) core.M {
	password, err := s.password()
	if err != nil {
		return core.M{"ok": false, "error": err.Error()}
	}
	conn, err := connect(ctx, s)
	if err != nil {
		return core.M{"ok": false, "error": "Нет соединения с каталогом: " + err.Error()}
	}
	defer conn.Close()
	if err := bindService(conn, s, password); err != nil {
		return core.M{"ok": false, "error": err.Error()}
	}
	out := core.M{"ok": true}
	if s.AdminGroup != "" {
		admins, err := members(conn, s, s.AdminGroup)
		if err != nil {
			return core.M{"ok": false, "error": "Группа администраторов не прочитана: " + err.Error()}
		}
		out["administrators"] = len(admins)
	}
	list, err := computers(conn, s)
	if err != nil {
		return core.M{"ok": false, "error": "Компьютеры не прочитаны: " + err.Error()}
	}
	out["computers"] = len(list)
	return out
}

// signIn is core.DirectorySignIn: the person's own password is checked by binding as that person.
func signIn(ctx context.Context, app *core.App, typed, password string) (*core.DirectoryIdentity, bool, error) {
	var s *Settings
	if err := app.DB.InTx(func(t *core.Tx) (err error) {
		s, err = load(t)
		return err
	}); err != nil {
		return nil, true, err
	}
	if !s.Enabled || s.AdminGroup == "" {
		return nil, false, nil
	}
	service, err := s.password()
	if err != nil {
		return nil, true, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, err := connect(ctx, s)
	if err != nil {
		return nil, true, err
	}
	defer conn.Close()
	if err := bindService(conn, s, service); err != nil {
		return nil, true, err
	}
	person, err := findAccount(conn, s, typed)
	if err != nil || person == nil {
		return nil, true, err
	}
	if err := conn.Bind(person.DN, password); err != nil {
		return nil, true, nil // a wrong password (or a disabled account): an ordinary failed sign-in
	}
	if err := bindService(conn, s, service); err != nil {
		return nil, true, err
	}
	member, err := memberOf(conn, s, person.DN, s.AdminGroup)
	if err != nil || !member {
		return nil, true, err
	}
	return &core.DirectoryIdentity{Username: person.Login, Name: person.Name, Department: person.Department, DN: person.DN}, true, nil
}

// ---- reconciliation ----

// Result of a reconciliation, kept for the console.
type Result struct {
	At         string   `json:"at"`
	OK         bool     `json:"ok"`
	Error      string   `json:"error"`
	Computers  int      `json:"computers"`
	WithAgent  int      `json:"with_agent"`
	NoAgent    []string `json:"no_agent"`            // enabled computers of the directory without an agent
	NotInAD    []string `json:"not_in_directory"`    // agents whose computer the directory does not know
	DisabledAD []string `json:"disabled_with_agent"` // computers disabled in the directory whose agent still reports
	Silent     []string `json:"silent_agents"`       // agents silent for more than a day while the directory saw their computer work later (SP-05)
	Privileged int      `json:"privileged"`
	Added      []string `json:"privileged_added"`
	Removed    []string `json:"privileged_removed"`
	Revoked    []string `json:"administrators_revoked"` // directory accounts switched off: no longer in the group
}

func short(host string) string {
	host = strings.ToLower(strings.TrimSpace(host))
	if i := strings.Index(host, "."); i > 0 {
		host = host[:i]
	}
	return host
}

func lastSync(c *core.Ctx) (any, error) {
	raw, found, err := core.GetSetting(c.Tx, resultKey)
	if err != nil || !found {
		return core.M{}, err
	}
	var r Result
	_ = json.Unmarshal(raw, &r)
	return r, nil
}

func syncNow(c *core.Ctx) (any, error) {
	var r *Result
	if err := outsideTx(c, func() { r = Sync(c.R.Context(), c.App, c.User.Username) }); err != nil {
		return nil, err
	}
	if r == nil {
		return nil, core.Fail(409, "Каталог не включён")
	}
	return r, nil
}

// Sync reads the directory and brings the platform in line with it; nil when the directory is not enabled.
func Sync(ctx context.Context, app *core.App, actor string) *Result {
	var s *Settings
	if err := app.DB.InTx(func(t *core.Tx) (err error) {
		s, err = load(t)
		return err
	}); err != nil || !s.Enabled {
		return nil
	}
	r := &Result{At: core.Now(), NoAgent: []string{}, NotInAD: []string{}, DisabledAD: []string{}, Added: []string{}, Removed: []string{}, Revoked: []string{}, Silent: []string{}}
	fail := func(err error) *Result {
		r.Error = err.Error()
		_ = app.DB.InTx(func(t *core.Tx) error {
			if err := core.PutSetting(t, resultKey, r); err != nil {
				return err
			}
			return core.SignedAudit(t, actor, "directory.sync_failed", "", core.M{"error": core.Truncate(r.Error, 300)})
		})
		return r
	}
	password, err := s.password()
	if err != nil {
		return fail(err)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	conn, err := connect(ctx, s)
	if err != nil {
		return fail(err)
	}
	defer conn.Close()
	if err := bindService(conn, s, password); err != nil {
		return fail(err)
	}
	list, err := computers(conn, s)
	if err != nil {
		return fail(err)
	}
	privileged := map[string]map[string]account{} // group -> login -> account
	for _, group := range s.PrivilegedGroups {
		people, err := members(conn, s, group)
		if err != nil {
			return fail(errors.New("group " + group + ": " + err.Error()))
		}
		privileged[group] = map[string]account{}
		for _, p := range people {
			privileged[group][p.Login] = p
		}
	}
	admins := map[string]bool{}
	if s.AdminGroup != "" {
		people, err := members(conn, s, s.AdminGroup)
		if err != nil {
			return fail(errors.New("group " + s.AdminGroup + ": " + err.Error()))
		}
		for _, p := range people {
			admins[p.Login] = true
		}
	}
	err = app.DB.InTx(func(t *core.Tx) error {
		endpoints, err := core.Select[core.Endpoint](t, "SELECT * FROM endpoints WHERE registered=?", true)
		if err != nil {
			return err
		}
		agents := map[string]string{}
		byName := map[string]*core.Endpoint{}
		for i, e := range endpoints {
			agents[short(e.Hostname)] = e.Hostname
			byName[short(e.Hostname)] = &endpoints[i]
		}
		known := map[string]bool{}
		for _, pc := range list {
			name := short(pc.Name)
			known[name] = true
			if pc.DNSName != "" {
				known[short(pc.DNSName)] = true
			}
			_, has := agents[name]
			switch {
			case has && pc.Disabled:
				r.DisabledAD = append(r.DisabledAD, pc.Name)
				r.WithAgent++
			case has:
				r.WithAgent++
				if endpoint := byName[name]; silentWhileWorking(endpoint, pc.LastLogon) {
					r.Silent = append(r.Silent, endpoint.Hostname)
					comment := "Агент молчит с " + endpoint.LastSeen + ", а каталог видел вход компьютера в домен " + core.Stamp(pc.LastLogon)
					if _, _, err := core.SystemIncident(t, endpoint, "Самозащита агента: агент перестал выходить на связь", "high", comment, ""); err != nil {
						return err
					}
				}
			case !pc.Disabled:
				r.NoAgent = append(r.NoAgent, pc.Name)
			}
		}
		r.Computers = len(list)
		for name, hostname := range agents {
			if !known[name] {
				r.NotInAD = append(r.NotInAD, hostname)
			}
		}
		sort.Strings(r.NoAgent)
		sort.Strings(r.NotInAD)
		sort.Strings(r.DisabledAD)
		sort.Strings(r.Silent)

		// Privileged accounts from groups: rows of a group follow its members; rows entered by hand stay.
		type row struct {
			ID      string `db:"id"`
			Account string `db:"account"`
			Source  string `db:"source"`
		}
		rows, err := core.Select[row](t, "SELECT id, account, source FROM privileged_accounts")
		if err != nil {
			return err
		}
		present := map[string]row{}
		for _, existing := range rows {
			present[existing.Account] = existing
		}
		wanted := map[string]string{} // account -> group
		names := map[string]string{}
		for _, group := range s.PrivilegedGroups {
			for login, person := range privileged[group] {
				if _, ok := wanted[login]; !ok {
					wanted[login], names[login] = group, person.Name
				}
			}
		}
		for login, group := range wanted {
			if _, ok := present[login]; ok {
				continue
			}
			if _, err := t.Exec(`INSERT INTO privileged_accounts (id, account, name, comment, added_by, added_at, source) VALUES (?, ?, ?, ?, ?, ?, ?)`,
				core.UID(), login, core.Truncate(names[login], 200), "Из группы каталога", "directory", core.Now(), group); err != nil {
				return err
			}
			r.Added = append(r.Added, login)
		}
		for login, existing := range present {
			if existing.Source != "" && wanted[login] == "" {
				if _, err := t.Exec("DELETE FROM privileged_accounts WHERE id=?", existing.ID); err != nil {
					return err
				}
				r.Removed = append(r.Removed, login)
			}
		}
		sort.Strings(r.Added)
		sort.Strings(r.Removed)
		r.Privileged = len(wanted)

		// Directory accounts of the console that left the group of administrators are switched off at once.
		if s.AdminGroup != "" {
			users, err := core.Select[core.User](t, "SELECT * FROM users WHERE source='directory' AND enabled=?", true)
			if err != nil {
				return err
			}
			for _, u := range users {
				if admins[u.Username] {
					continue
				}
				if _, err := t.Exec("UPDATE users SET enabled=? WHERE id=?", false, u.ID); err != nil {
					return err
				}
				if _, err := t.Exec("DELETE FROM sessions WHERE user_id=?", u.ID); err != nil {
					return err
				}
				if err := core.BumpAccessRevision(t, u.ID); err != nil {
					return err
				}
				r.Revoked = append(r.Revoked, u.Username)
			}
		}
		r.OK = true
		if err := core.PutSetting(t, resultKey, r); err != nil {
			return err
		}
		return core.SignedAudit(t, actor, "directory.synced", "", core.M{"computers": r.Computers, "no_agent": len(r.NoAgent),
			"not_in_directory": len(r.NotInAD), "privileged_added": r.Added, "privileged_removed": r.Removed, "administrators_revoked": r.Revoked})
	})
	if err != nil {
		return fail(err)
	}
	return r
}

func background(ctx context.Context, app *core.App) {
	if app.Cfg.TestHooks {
		return
	}
	app.Go(func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				Sync(ctx, app, "system")
			}
		}
	})
}

// silentWhileWorking: the agent has not called for more than a day and the directory saw its computer log on to the
// domain after that, plus a day (lastLogonTimestamp is replicated with a delay of up to two weeks, so this finds
// agents that were removed or stopped some time ago, not the same day) (ТЗ 2.1, SP-05). An agent removed at the order
// of the officer is not among them.
func silentWhileWorking(endpoint *core.Endpoint, lastLogon time.Time) bool {
	if endpoint == nil || !endpoint.Enabled || lastLogon.IsZero() || endpoint.LastSeen == "" {
		return false
	}
	seen, err := core.ParseTime(endpoint.LastSeen)
	if err != nil || core.AgentRemoved(endpoint, time.Now()) {
		return false
	}
	return time.Since(seen) > 24*time.Hour && lastLogon.After(seen.Add(24*time.Hour))
}
