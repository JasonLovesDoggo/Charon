package analyzer

import (
	"regexp"
	"strings"

	ahocorasick "github.com/cloudflare/ahocorasick"
)

type redactor struct {
	re      *regexp.Regexp
	with    string
	anchors []string
	mask    uint64
}

var redactors = []*redactor{
	{re: regexp.MustCompile(`(?is)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`), with: "[REDACTED_PRIVATE_KEY]", anchors: []string{"private key"}},
	{re: regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|api[_-]?key|secret)[ \t]*=[ \t]*["'][^"']+["']`), with: "$1=[REDACTED]", anchors: []string{"password", "passwd", "pwd", "token", "apikey", "api_key", "api-key", "secret"}},
	{re: regexp.MustCompile(`(?i)\b(password|passwd|pwd|token|api[_-]?key|secret)[ \t]*=[ \t]*[^\s'"]+`), with: "$1=[REDACTED]", anchors: []string{"password", "passwd", "pwd", "token", "apikey", "api_key", "api-key", "secret"}},
	{re: regexp.MustCompile(`(?i)(--(?:password|passwd|token|api-key|secret)(?:=|[ \t]+))["'][^"']+["']`), with: "${1}[REDACTED]", anchors: []string{"--password", "--passwd", "--token", "--api-key", "--secret"}},
	{re: regexp.MustCompile(`(?i)(--(?:password|passwd|token|api-key|secret)(?:=|[ \t]+))[^\s'"]+`), with: "${1}[REDACTED]", anchors: []string{"--password", "--passwd", "--token", "--api-key", "--secret"}},
	{re: regexp.MustCompile(`(?i)(sshpass[ \t]+-p[ \t]+)["'][^"']+["']`), with: "${1}[REDACTED]", anchors: []string{"sshpass"}},
	{re: regexp.MustCompile(`(?i)(sshpass[ \t]+-p[ \t]+)[^\s'"]+`), with: "${1}[REDACTED]", anchors: []string{"sshpass"}},
	{re: regexp.MustCompile(`(?i)(bearer[ \t]+)[a-z0-9._~+/=-]+`), with: "${1}[REDACTED]", anchors: []string{"bearer"}},
	{re: regexp.MustCompile(`(?i)(basic[ \t]+)[a-z0-9+/=]+`), with: "${1}[REDACTED]", anchors: []string{"basic"}},
	{re: regexp.MustCompile(`([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^@\s/]+@`), with: "${1}[REDACTED]@", anchors: []string{"://"}},
	{re: regexp.MustCompile(`AKIA[0-9A-Z]{16}`), with: "[REDACTED_AWS_ACCESS_KEY]", anchors: []string{"akia"}},
	{re: regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`), with: "[REDACTED_OPENAI_KEY]", anchors: []string{"sk-"}},
	{re: regexp.MustCompile(`gh[pousr]_[A-Za-z0-9_]{20,}`), with: "[REDACTED_GITHUB_TOKEN]", anchors: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"}},
}

var (
	patterns []string
	matcher  *ahocorasick.Matcher
)

func init() {
	idx := map[string]int{}
	for _, r := range redactors {
		var m uint64
		for _, a := range r.anchors {
			j, ok := idx[a]
			if !ok {
				j = len(patterns)
				idx[a] = j
				patterns = append(patterns, a)
			}
			m |= uint64(1) << uint(j)
		}
		r.mask = m
	}
	if len(patterns) > 64 {
		panic("analyzer: more than 64 anchors")
	}
	matcher = ahocorasick.NewStringMatcher(patterns)
}

func present(lower string) uint64 {
	var m uint64
	for _, h := range matcher.Match([]byte(lower)) {
		m |= uint64(1) << uint(h)
	}
	return m
}

func Redact(s string) string {
	lower := strings.ToLower(s)
	m := present(lower)
	if m == 0 {
		return s
	}
	for _, r := range redactors {
		if m&r.mask == 0 {
			continue
		}
		out := r.re.ReplaceAllString(s, r.with)
		if out != s {
			s = out
			lower = strings.ToLower(s)
			m = present(lower)
		}
	}
	return s
}
