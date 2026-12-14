package keys

import (
	"net/url"
	"regexp"
	"strings"
)

// A Postgres DSN is configuration, but one that carries a password is a
// credential: it is read like the others, from NAME_FILE or -dsn-file, and
// refused inline unless inline secrets are allowed. A DSN with no password in it (the
// password in a passfile=/PGPASSFILE file, or certificate authentication)
// stays configuration: it may be given inline in either mode, without a
// warning.

// The DSNs the services read.
var (
	TokenizeDSNSource = SecretSource{"tokenize service Postgres DSN", "TOKENIZE_DSN", "dsn"}
	VaultDSNSource    = SecretSource{"vault service Postgres DSN", "VAULT_DSN", "dsn"}
	RotateDSNSource   = SecretSource{"rotation Postgres DSN", "ROTATE_DSN", "dsn"}
)

// keywordPassword finds a password key in keyword/value form
// ("host=db user=tok password=..."), allowing spaces around the '='.
var keywordPassword = regexp.MustCompile(`(^|\s)password\s*=`)

// DSNHasPassword reports whether dsn, in URL or keyword/value form, carries a
// password: in the userinfo, as a password= query parameter, or as a
// password key. A URL that does not parse is assumed to carry one, so that a
// malformed DSN is never let through the default refusal on a guess.
func DSNHasPassword(dsn string) bool {
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return true
		}
		if u.User != nil {
			if _, ok := u.User.Password(); ok {
				return true
			}
		}
		return u.Query().Get("password") != ""
	}
	return keywordPassword.MatchString(dsn)
}

// ResolveDSN returns the DSN src: the contents of file when file is set,
// otherwise inline. An inline DSN carrying a password is handled exactly as
// ResolveSecret handles an inline credential — warned about, or refused under
// requireFiles; one without a password is returned as it is. Setting both is
// refused. Neither the warning nor the error ever contains the DSN.
func ResolveDSN(src SecretSource, inline, file string, requireFiles bool) (value string, warning string, err error) {
	if file == "" && inline != "" && !DSNHasPassword(inline) {
		return inline, "", nil
	}
	return ResolveSecret(src, inline, file, requireFiles)
}
