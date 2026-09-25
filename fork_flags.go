package main

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	mcpproxy "github.com/sigbit/mcp-auth-proxy/v2/pkg/mcp-proxy"
	"github.com/spf13/cobra"
)

// forkFlags holds the raw values of the flags added by the Virtual-Computing
// fork. They live in their own file and reach Run as one mcpproxy.Options
// value, so upstream changes to main.go rarely conflict with them.
type forkFlags struct {
	passwordWithOIDC  bool
	passwordRateLimit string
	accessTokenTTL    string
	refreshTokenTTL   string
	tokensValidFrom   string
	sessionTTL        string
	passthroughRoutes string
	passthroughBody   string
}

func registerForkFlags(cmd *cobra.Command, f *forkFlags) {
	cmd.Flags().BoolVar(&f.passwordWithOIDC, "password-with-oidc", getEnvBoolWithDefault("PASSWORD_MET_OIDC", false), "Keep password login enabled when an external login provider (OIDC, Google, GitHub) is configured. By default PASSWORD and PASSWORD_HASH are ignored as soon as such a provider is active")
	cmd.Flags().StringVar(&f.passwordRateLimit, "password-rate-limit", getEnvWithDefault("PASSWORD_RATE_LIMIT", "5"), "Maximum number of failed password logins per client IP per minute; further attempts get HTTP 429. 0 disables the limit")
	cmd.Flags().StringVar(&f.accessTokenTTL, "access-token-ttl", getEnvWithDefault("ACCESS_TOKEN_TTL", "24h"), "Lifetime of issued access tokens (Go duration such as 1h or 90m, or whole days such as 7d)")
	cmd.Flags().StringVar(&f.refreshTokenTTL, "refresh-token-ttl", getEnvWithDefault("REFRESH_TOKEN_TTL", "30d"), "Lifetime of issued refresh tokens; every refresh starts it again (Go duration or whole days such as 30d)")
	cmd.Flags().StringVar(&f.tokensValidFrom, "tokens-valid-from", getEnvWithDefault("TOKENS_GELDIG_VANAF", ""), "RFC 3339 time (e.g. 2026-09-25T14:00:00Z); access and refresh tokens from logins before it are refused, which revokes every connection without rotating the signing key")
	cmd.Flags().StringVar(&f.sessionTTL, "session-ttl", getEnvWithDefault("SESSION_TTL", "12h"), "How long a browser login stays usable, counted from the login; the session cookie is refused on the server side after that, also when copied out of the browser (Go duration or whole days)")
	cmd.Flags().StringVar(&f.passthroughRoutes, "passthrough-routes", getEnvWithDefault("PASSTHROUGH_ROUTES", ""), "Comma-separated prefix=target pairs (e.g. /upload/=http://127.0.0.1:8082) that are proxied without authentication to a loopback target; the path is forwarded unchanged")
	cmd.Flags().StringVar(&f.passthroughBody, "passthrough-max-body", getEnvWithDefault("PASSTHROUGH_MAX_BODY", "12MB"), "Maximum request body on passthrough routes, in bytes or with a KB/MB/GB suffix (powers of 1024)")
}

// options validates the raw flag values. Errors name the environment
// variable, because that is how the proxy is configured in practice.
func (f forkFlags) options() (mcpproxy.Options, error) {
	opts := mcpproxy.Options{PasswordWithOIDC: f.passwordWithOIDC}

	limit, err := strconv.Atoi(strings.TrimSpace(f.passwordRateLimit))
	if err != nil || limit < 0 {
		return opts, fmt.Errorf("PASSWORD_RATE_LIMIT must be a whole number >= 0, got %q", f.passwordRateLimit)
	}
	opts.PasswordRateLimit = limit

	if opts.AccessTokenTTL, err = parseTTL(f.accessTokenTTL); err != nil {
		return opts, fmt.Errorf("ACCESS_TOKEN_TTL: %w", err)
	}
	if opts.RefreshTokenTTL, err = parseTTL(f.refreshTokenTTL); err != nil {
		return opts, fmt.Errorf("REFRESH_TOKEN_TTL: %w", err)
	}

	if v := strings.TrimSpace(f.tokensValidFrom); v != "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			return opts, fmt.Errorf("TOKENS_GELDIG_VANAF must be an RFC 3339 time such as 2026-09-25T14:00:00Z, got %q", f.tokensValidFrom)
		}
		opts.TokensValidFrom = t
	}

	if opts.SessionTTL, err = parseTTL(f.sessionTTL); err != nil {
		return opts, fmt.Errorf("SESSION_TTL: %w", err)
	}

	opts.PassthroughRoutes = strings.TrimSpace(f.passthroughRoutes)
	if opts.PassthroughMaxBody, err = parseByteSize(f.passthroughBody); err != nil {
		return opts, fmt.Errorf("PASSTHROUGH_MAX_BODY: %w", err)
	}

	return opts, nil
}

// parseByteSize accepts a number of bytes, optionally followed by K, KB, M,
// MB, G or GB (powers of 1024, case-insensitive).
func parseByteSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	multiplier := int64(1)
	for _, unit := range []struct {
		suffix string
		factor int64
	}{{"KB", 1 << 10}, {"MB", 1 << 20}, {"GB", 1 << 30}, {"K", 1 << 10}, {"M", 1 << 20}, {"G", 1 << 30}, {"B", 1}} {
		if rest, ok := strings.CutSuffix(s, unit.suffix); ok {
			s, multiplier = strings.TrimSpace(rest), unit.factor
			break
		}
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n <= 0 || n > (1<<62)/multiplier {
		return 0, fmt.Errorf("invalid size (use e.g. 12MB or 1048576)")
	}
	return n * multiplier, nil
}

// parseTTL accepts a Go duration ("24h", "90m") or a whole number of days
// ("30d"), because time.ParseDuration has no day unit and refresh-token
// lifetimes are naturally expressed in days.
func parseTTL(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	var d time.Duration
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.Atoi(days)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		d = time.Duration(n) * 24 * time.Hour
	} else {
		var err error
		d, err = time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q (use e.g. 1h, 90m or 30d)", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("duration must be positive, got %q", s)
	}
	return d, nil
}
