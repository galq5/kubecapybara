package agent

import "regexp"

// redaction masks one way secrets are passed on a command line. The value
// is replaced by ***, what comes before it (group 1) is kept.
type redaction struct {
	re   *regexp.Regexp
	with string
}

// A value ends at white space or a quote: arguments are joined with
// spaces, and `sh -c "..."` keeps its inner quotes. Within them a value can be
// quoted itself.
const (
	secretValue = `[^\s"']+`
	secretArg   = `(?:"[^"]*"|'[^']*'|` + secretValue + `)`
)

var redactions = []redaction{
	// -H "Authorization: Bearer eyJ..." (the scheme is not the secret)
	{regexp.MustCompile(`(?i)\b((?:proxy-)?authorization\s*[:=]\s*)(?:[a-z][a-z0-9_-]*\s+)?` + secretValue), "${1}***"},
	{regexp.MustCompile(`(?i)\b((?:set-)?cookie\s*:\s*)[^"']+`), "${1}***"},
	// --password=x, TOKEN=y, "pwd: z", --api-key z
	{regexp.MustCompile(`(?i)((?:password|passwd|pwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?|auth)[a-z0-9_-]*\s*[=:]\s*|--?(?:password|passwd|passphrase|secret|token|api[-_]?key|access[-_]?key|private[-_]?key|credentials?)[a-z0-9_-]*\s+)("[^"]*"|'[^']*'|\S+)`), "${1}***"},
	// DB_PASS=x, --pass x, --requirepass x, CONFIG SET masterauth x
	{regexp.MustCompile(`(?i)((?:\b|_)[a-z0-9]*pass\s*[=:]\s*|--?(?:[a-z0-9]+[-_])*pass\s+|\b(?:requirepass|masterauth|auth-pass\s+\S+)\s+)` + secretArg), "${1}***"},
	// SQL: IDENTIFIED BY 'x', ALTER ROLE a PASSWORD 'x', SET PASSWORD FOR 'u'@'h' = 'x'
	{regexp.MustCompile(`(?i)(\b(?:identified\s+(?:with\s+\S+\s+)?(?:by|as)(?:\s+password)?|password|set\s+password\s[^=;]*=)\s*\(?\s*)(?:'[^']*'|"[^"]*")`), "${1}***"},
	// postgres://user:password@host, and a long user name that is a token
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@"']*:)[^\s/@"']*@`), "${1}***@"},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)[^\s/:@"']{20,}@`), "${1}***@"},
	// curl -u user:password
	{regexp.MustCompile(`((?:^|\s)(?:-u|-U|--user|--proxy-user)[\s=]*["']?[^\s:"'/]*[^\s:"'/\d][^\s:"'/]*:)` + secretArg), "${1}***"},
	// tools with a password flag of their own
	{regexp.MustCompile(`((?:^|[\s/;|&("'])(?:mysql|mariadb)[a-z_-]*\s(?:[^;|&]*?\s)?-p)` + secretArg), "${1}***"},
	{regexp.MustCompile(`((?:^|[\s/;|&("'])(?:sshpass|mongo[a-z]*)\s(?:[^;|&]*?\s)?-p\s*)` + secretArg), "${1}***"},
	{regexp.MustCompile(`((?:^|[\s/;|&("'])(?:redis-cli|valkey-cli)\s(?:[^;|&]*?\s)?-a\s+)` + secretArg), "${1}***"},
	{regexp.MustCompile(`((?:^|[\s/;|&("'])ldap[a-z]+\s(?:[^;|&]*?\s)?-w\s*)` + secretArg), "${1}***"},
	{regexp.MustCompile(`(\bpass:)` + secretValue), "${1}***"}, // openssl -passin pass:x
	// tokens recognisable by their format, wherever they are
	{regexp.MustCompile(`()\b(?:eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]*)?|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|xox[a-z]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,})`), "${1}***"},
}

// RedactArgs masks secrets in a command line so that it can be shown. It
// knows the common ways to pass one; a secret in an unusual place still
// shows.
func RedactArgs(args string) string {
	for _, r := range redactions {
		args = r.re.ReplaceAllString(args, r.with)
	}
	return args
}
