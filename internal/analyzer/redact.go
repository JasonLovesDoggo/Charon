package analyzer

import "regexp"

var redactors = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), "[REDACTED_PRIVATE_KEY]"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|api[_-]?key|secret)\s*=\s*["'][^"']+["']`), "$1=[REDACTED]"},
	{regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|api[_-]?key|secret)\s*=\s*[^\s'"]+`), "$1=[REDACTED]"},
	{regexp.MustCompile(`(?i)(--(?:password|passwd|token|api-key|secret)(?:=|\s+))["'][^"']+["']`), "${1}[REDACTED]"},
	{regexp.MustCompile(`(?i)(--(?:password|passwd|token|api-key|secret)(?:=|\s+))[^\s'"]+`), "${1}[REDACTED]"},
	{regexp.MustCompile(`(?i)(sshpass\s+-p\s+)["'][^"']+["']`), "${1}[REDACTED]"},
	{regexp.MustCompile(`(?i)(sshpass\s+-p\s+)[^\s'"]+`), "${1}[REDACTED]"},
	{regexp.MustCompile(`(?i)(bearer\s+)[a-z0-9._~+/=-]+`), "${1}[REDACTED]"},
	{regexp.MustCompile(`(?i)(basic\s+)[a-z0-9+/=]+`), "${1}[REDACTED]"},
	{regexp.MustCompile(`([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@`), "${1}[REDACTED]@"},
	{regexp.MustCompile(`AKIA[0-9A-Z]{16}`), "[REDACTED_AWS_ACCESS_KEY]"},
	{regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`), "[REDACTED_OPENAI_KEY]"},
	{regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`), "[REDACTED_GITHUB_TOKEN]"},
}

func Redact(s string) string {
	for _, redactor := range redactors {
		s = redactor.re.ReplaceAllString(s, redactor.with)
	}
	return s
}
