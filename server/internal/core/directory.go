package core

import (
	"context"
	"strings"
)

// DirectoryIdentity is what the university directory (Active Directory or LDAP) says about an account whose
// password it has just accepted and which may use the console.
type DirectoryIdentity struct {
	Username   string // the login, lower case, without the domain (sAMAccountName or uid)
	Name       string
	Department string
	DN         string
}

// DirectorySignIn checks a password with the university directory. It is set by the directory module and runs
// outside any transaction, since it waits for the network. configured is false when no directory is set up;
// identity is nil for a wrong password or an account outside the group of administrators.
var DirectorySignIn func(ctx context.Context, app *App, login, password string) (identity *DirectoryIdentity, configured bool, err error)

// SSOLogoutURL is set by the single sign-on module: where the browser of an SSO account goes after leaving the
// console, so that the session at the identity provider ends too ("" for none).
var SSOLogoutURL func(c *Ctx, idToken string) string

// DirectoryLogin reduces the forms a person may type ("KAZUTB\a.ivanov", "a.ivanov@kaztbu.edu.kz") to the login.
func DirectoryLogin(typed string) string {
	login := strings.TrimSpace(typed)
	if i := strings.LastIndex(login, `\`); i >= 0 {
		login = login[i+1:]
	}
	if i := strings.Index(login, "@"); i >= 0 {
		login = login[:i]
	}
	return strings.ToLower(login)
}
