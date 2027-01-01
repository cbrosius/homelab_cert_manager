package main

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestFormatRequestLogStripsOIDCCallbackQuery(t *testing.T) {
	ts := time.Date(2027, 1, 1, 18, 0, 0, 0, time.UTC)

	tests := []struct {
		name     string
		path     string
		want     string
		notWant  []string
	}{
		{
			name:    "strips query params on OIDC callback",
			path:    "/auth/oidc/callback?code=secret-one-time-code&state=random-state-value",
			want:    `"/auth/oidc/callback"`,
			notWant: []string{"secret-one-time-code", "random-state-value", "?code=", "&state="},
		},
		{
			name: "keeps path without query on OIDC callback",
			path: "/auth/oidc/callback",
			want: `"/auth/oidc/callback"`,
		},
		{
			name: "preserves query params on other routes",
			path: "/login?error=invalid",
			want: `"/login?error=invalid"`,
		},
		{
			name: "preserves query params on prefix-similar routes",
			path: "/auth/oidc/callback-other?foo=bar",
			want: `"/auth/oidc/callback-other?foo=bar"`,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			line := formatRequestLog(gin.LogFormatterParams{
				TimeStamp:  ts,
				StatusCode: http.StatusSeeOther,
				Latency:    2 * time.Millisecond,
				ClientIP:   "127.0.0.1",
				Method:     http.MethodGet,
				Path:       tc.path,
			})

			if !strings.Contains(line, tc.want) {
				t.Errorf("log line %q does not contain %q", line, tc.want)
			}
			for _, forbidden := range tc.notWant {
				if strings.Contains(line, forbidden) {
					t.Errorf("log line %q should not contain %q", line, forbidden)
				}
			}
		})
	}
}
