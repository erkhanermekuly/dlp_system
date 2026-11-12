package directory

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// inChain is the matching rule of Active Directory that follows nested groups (LDAP_MATCHING_RULE_IN_CHAIN).
const inChain = "1.2.840.113556.1.4.1941"

// account is a person of the directory.
type account struct {
	DN         string
	Login      string
	Name       string
	Department string
}

// computer is a computer account of the directory.
type computer struct {
	Name      string
	DNSName   string
	OS        string
	LastLogon time.Time
	Disabled  bool
}

func tlsConfig(s *Settings) (*tls.Config, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if strings.TrimSpace(s.CAPEM) != "" && !pool.AppendCertsFromPEM([]byte(s.CAPEM)) {
		return nil, errors.New("the CA certificate is not PEM")
	}
	return &tls.Config{ServerName: u.Hostname(), RootCAs: pool, MinVersion: tls.VersionTLS12}, nil
}

// connect opens an encrypted connection: ldaps://, or ldap:// with StartTLS. A password never travels in clear.
func connect(ctx context.Context, s *Settings) (*ldap.Conn, error) {
	config, err := tlsConfig(s)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second}
	conn, err := ldap.DialURL(s.URL, ldap.DialWithTLSConfig(config), ldap.DialWithDialer(dialer))
	if err != nil {
		return nil, err
	}
	conn.SetTimeout(15 * time.Second)
	if strings.HasPrefix(strings.ToLower(s.URL), "ldap://") {
		if err := conn.StartTLS(config); err != nil {
			conn.Close()
			return nil, fmt.Errorf("StartTLS: %w", err)
		}
	}
	go func() {
		<-ctx.Done()
		conn.Close()
	}()
	return conn, nil
}

func bindService(conn *ldap.Conn, s *Settings, password string) error {
	if err := conn.Bind(s.BindDN, password); err != nil {
		return fmt.Errorf("the service account was not accepted: %w", err)
	}
	return nil
}

func (s *Settings) ad() bool { return s.Flavor != "ldap" }

func first(entry *ldap.Entry, names ...string) string {
	for _, name := range names {
		if v := entry.GetAttributeValue(name); v != "" {
			return v
		}
	}
	return ""
}

func toAccount(s *Settings, entry *ldap.Entry) account {
	login := first(entry, "sAMAccountName", "uid")
	return account{DN: entry.DN, Login: strings.ToLower(login), Name: first(entry, "displayName", "cn"), Department: first(entry, "department", "ou")}
}

var personAttributes = []string{"sAMAccountName", "uid", "displayName", "cn", "department", "ou", "userPrincipalName"}

// findAccount looks a person up by the login, the user principal name being accepted for Active Directory.
func findAccount(conn *ldap.Conn, s *Settings, typed string) (*account, error) {
	login := strings.TrimSpace(typed)
	if i := strings.LastIndex(login, `\`); i >= 0 {
		login = login[i+1:]
	}
	filter := ""
	if s.ad() {
		short := login
		if i := strings.Index(short, "@"); i >= 0 {
			short = short[:i]
		}
		filter = fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(|(sAMAccountName=%s)(userPrincipalName=%s)))",
			ldap.EscapeFilter(short), ldap.EscapeFilter(login))
	} else {
		if i := strings.Index(login, "@"); i >= 0 {
			login = login[:i]
		}
		filter = fmt.Sprintf("(&(objectClass=person)(uid=%s))", ldap.EscapeFilter(login))
	}
	result, err := conn.Search(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 2, 15, false,
		filter, personAttributes, nil))
	if err != nil {
		return nil, err
	}
	if len(result.Entries) != 1 {
		return nil, nil // no such person, or the login is ambiguous
	}
	found := toAccount(s, result.Entries[0])
	return &found, nil
}

// memberOf tells whether a person belongs to a group, nested groups included in Active Directory.
func memberOf(conn *ldap.Conn, s *Settings, personDN, groupDN string) (bool, error) {
	filter := fmt.Sprintf("(memberOf=%s)", ldap.EscapeFilter(groupDN))
	if s.ad() {
		filter = fmt.Sprintf("(memberOf:%s:=%s)", inChain, ldap.EscapeFilter(groupDN))
	}
	result, err := conn.Search(ldap.NewSearchRequest(personDN, ldap.ScopeBaseObject, ldap.NeverDerefAliases, 1, 15, false,
		filter, []string{"dn"}, nil))
	if err != nil {
		var e *ldap.Error
		if errors.As(err, &e) && e.ResultCode == ldap.LDAPResultNoSuchObject {
			return false, nil
		}
		return false, err
	}
	return len(result.Entries) == 1, nil
}

// members lists the people of a group, nested groups included in Active Directory.
func members(conn *ldap.Conn, s *Settings, groupDN string) ([]account, error) {
	filter := fmt.Sprintf("(&(objectClass=person)(memberOf=%s))", ldap.EscapeFilter(groupDN))
	if s.ad() {
		filter = fmt.Sprintf("(&(objectCategory=person)(objectClass=user)(memberOf:%s:=%s))", inChain, ldap.EscapeFilter(groupDN))
	}
	result, err := conn.SearchWithPaging(ldap.NewSearchRequest(s.BaseDN, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 60, false,
		filter, personAttributes, nil), 500)
	if err != nil {
		return nil, err
	}
	out := make([]account, 0, len(result.Entries))
	for _, entry := range result.Entries {
		if a := toAccount(s, entry); a.Login != "" {
			out = append(out, a)
		}
	}
	return out, nil
}

// fileTime turns a Windows FILETIME (100 ns since 1601) into a time; zero for none.
func fileTime(value string) time.Time {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}
	}
	return time.Unix(0, (n-116444736000000000)*100).UTC()
}

// computers lists the computer accounts of the directory.
func computers(conn *ldap.Conn, s *Settings) ([]computer, error) {
	base := s.ComputersBase
	if base == "" {
		base = s.BaseDN
	}
	filter, attributes := "(objectClass=computer)", []string{"cn", "dNSHostName", "operatingSystem", "lastLogonTimestamp", "userAccountControl"}
	if !s.ad() {
		filter, attributes = "(|(objectClass=device)(objectClass=ipHost))", []string{"cn", "ipHostNumber"}
	}
	result, err := conn.SearchWithPaging(ldap.NewSearchRequest(base, ldap.ScopeWholeSubtree, ldap.NeverDerefAliases, 0, 120, false,
		filter, attributes, nil), 500)
	if err != nil {
		return nil, err
	}
	out := make([]computer, 0, len(result.Entries))
	for _, entry := range result.Entries {
		control, _ := strconv.Atoi(entry.GetAttributeValue("userAccountControl"))
		out = append(out, computer{Name: entry.GetAttributeValue("cn"), DNSName: entry.GetAttributeValue("dNSHostName"),
			OS: entry.GetAttributeValue("operatingSystem"), LastLogon: fileTime(entry.GetAttributeValue("lastLogonTimestamp")),
			Disabled: control&2 != 0})
	}
	return out, nil
}
