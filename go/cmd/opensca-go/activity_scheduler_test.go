package main

import "testing"

func TestEffectiveActivityMaxRepos(t *testing.T) {
	cases := []struct {
		token      string
		configured int
		want       int
	}{
		{token: "", configured: 200, want: anonymousActivityMaxRepos},
		{token: "", configured: 5, want: 5},
		{token: "", configured: 0, want: anonymousActivityMaxRepos},
		{token: "ghp_x", configured: 200, want: 200},
		{token: "  ", configured: 50, want: anonymousActivityMaxRepos},
	}
	for _, tc := range cases {
		if got := effectiveActivityMaxRepos(tc.token, tc.configured); got != tc.want {
			t.Errorf("effectiveActivityMaxRepos(%q, %d) = %d, want %d", tc.token, tc.configured, got, tc.want)
		}
	}
}
