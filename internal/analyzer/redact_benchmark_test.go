package analyzer

import (
	"strings"
	"testing"
)

var redactSink string

func BenchmarkRedactThroughput(b *testing.B) {
	cases := []struct {
		name  string
		input string
	}{
		{
			name:  "clean_1mib",
			input: strings.Repeat("printf 'hello world'\n", 1<<20/21),
		},
		{
			name: "secrets_4kib",
			input: strings.Repeat(
				`export API_KEY="sk-abcdefghijklmnopqrstuvwxyz" password=hunter2 curl -H 'Authorization: Bearer deadbeef' https://alice:opensesame@example.test/path`+"\n",
				28,
			),
		},
		{
			name: "private_key_64kib",
			input: "cat <<EOF\n-----BEGIN OPENSSH PRIVATE KEY-----\n" +
				strings.Repeat("abcdefghijklmnopqrstuvwxyz0123456789\n", 1700) +
				"-----END OPENSSH PRIVATE KEY-----\nEOF\n",
		},
	}

	for _, tc := range cases {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(tc.input)))
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				redactSink = Redact(tc.input)
			}
		})
	}
}
