package proxy

import (
	"testing"

	"charon/internal/analyzer"
)

func TestShouldInvestigateRequester(t *testing.T) {
	tests := []struct {
		name         string
		risk         analyzer.RiskLevel
		summaryCount int
		threshold    string
		want         bool
	}{
		{
			name:         "skips empty requester graph",
			risk:         analyzer.RiskCritical,
			summaryCount: 0,
			threshold:    string(analyzer.RiskMedium),
			want:         false,
		},
		{
			name:         "investigates clustered low risk activity",
			risk:         analyzer.RiskLow,
			summaryCount: 2,
			threshold:    string(analyzer.RiskMedium),
			want:         true,
		},
		{
			name:         "investigates single high risk session",
			risk:         analyzer.RiskHigh,
			summaryCount: 1,
			threshold:    string(analyzer.RiskMedium),
			want:         true,
		},
		{
			name:         "skips single low risk session",
			risk:         analyzer.RiskLow,
			summaryCount: 1,
			threshold:    string(analyzer.RiskMedium),
			want:         false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := shouldInvestigateRequester(tt.risk, tt.summaryCount, tt.threshold)
			if got != tt.want {
				t.Fatalf("shouldInvestigateRequester() = %v, want %v", got, tt.want)
			}
		})
	}
}
