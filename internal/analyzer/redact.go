package analyzer

import "regexp"

var redactors = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
	{regexp.MustCompile(`(?i)(password|passwd|pwd|token|api[_-]?key|secret)=([^\s'"]+)`), "$1=[REDACTED]"},
	{regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._~+/=-]+`), "${1}[REDACTED]"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "[REDACTED_AWS_ACCESS_KEY]"},
}

func Redact(s string) string {
	for _, redactor := range redactors {
		s = redactor.re.ReplaceAllString(s, redactor.with)
	}
	return s
}
