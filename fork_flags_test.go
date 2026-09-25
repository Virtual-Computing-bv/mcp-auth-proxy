package main

import (
	"testing"
	"time"

	mcpproxy "github.com/sigbit/mcp-auth-proxy/v2/pkg/mcp-proxy"
	"github.com/stretchr/testify/require"
)

// runWithArgs executes the root command and returns the Options Run received.
func runWithArgs(t *testing.T, args ...string) mcpproxy.Options {
	t.Helper()
	var received mcpproxy.Options
	runner := proxyRunnerFunc(func(listen string,
		tlsListen string,
		autoTLS bool,
		tlsHost string,
		tlsDirectoryURL string,
		tlsAcceptTOS bool,
		tlsCertFile string,
		tlsKeyFile string,
		dataPath string,
		repositoryBackend string,
		repositoryDSN string,
		externalURL string,
		googleClientID string,
		googleClientSecret string,
		googleAllowedUsers []string,
		googleAllowedWorkspaces []string,
		githubURL string,
		githubAPIURL string,
		githubClientID string,
		githubClientSecret string,
		githubAllowedUsers []string,
		githubAllowedOrgs []string,
		oidcConfigurationURL string,
		oidcClientID string,
		oidcClientSecret string,
		oidcScopes []string,
		oidcUserIDField string,
		oidcProviderName string,
		oidcAllowedUsers []string,
		oidcAllowedUsersGlob []string,
		oidcAllowedAttributes map[string][]string,
		oidcAllowedAttributesGlob map[string][]string,
		oidcPrompt string,
		noProviderAutoSelect bool,
		password string,
		passwordHash string,
		trustedProxy []string,
		proxyHeaders []string,
		proxyBearerToken string,
		forwardAuthorizationHeader bool,
		proxyTarget []string,
		httpStreamingOnly bool,
		headerMapping map[string]string,
		headerMappingBase string,
		opts mcpproxy.Options,
	) error {
		received = opts
		return nil
	})

	cmd := newRootCommand(runner)
	cmd.SetArgs(append(args, "http://backend"))
	require.NoError(t, cmd.Execute())
	return received
}

func clearForkEnv(t *testing.T) {
	t.Helper()
	for _, key := range []string{"PASSWORD_MET_OIDC", "PASSWORD_RATE_LIMIT", "ACCESS_TOKEN_TTL", "REFRESH_TOKEN_TTL", "TOKENS_GELDIG_VANAF", "SESSION_TTL", "PASSTHROUGH_ROUTES", "PASSTHROUGH_MAX_BODY"} {
		t.Setenv(key, "")
	}
}

func TestForkFlags_Defaults(t *testing.T) {
	clearForkEnv(t)

	opts := runWithArgs(t)
	require.False(t, opts.PasswordWithOIDC)
	require.Equal(t, 5, opts.PasswordRateLimit)
	require.Equal(t, 24*time.Hour, opts.AccessTokenTTL)
	require.Equal(t, 30*24*time.Hour, opts.RefreshTokenTTL)
	require.True(t, opts.TokensValidFrom.IsZero())
	require.Equal(t, 12*time.Hour, opts.SessionTTL)
	require.Empty(t, opts.PassthroughRoutes)
	require.EqualValues(t, 12<<20, opts.PassthroughMaxBody)
}

func TestForkFlags_FromEnv(t *testing.T) {
	clearForkEnv(t)
	t.Setenv("PASSWORD_MET_OIDC", "1")
	t.Setenv("PASSWORD_RATE_LIMIT", "0")
	t.Setenv("ACCESS_TOKEN_TTL", "1h")
	t.Setenv("REFRESH_TOKEN_TTL", "7d")
	t.Setenv("TOKENS_GELDIG_VANAF", "2026-09-25T14:00:00+02:00")
	t.Setenv("SESSION_TTL", "90m")
	t.Setenv("PASSTHROUGH_ROUTES", "/upload/=http://127.0.0.1:8082")
	t.Setenv("PASSTHROUGH_MAX_BODY", "20MB")

	opts := runWithArgs(t)
	require.True(t, opts.PasswordWithOIDC)
	require.Equal(t, 0, opts.PasswordRateLimit)
	require.Equal(t, time.Hour, opts.AccessTokenTTL)
	require.Equal(t, 7*24*time.Hour, opts.RefreshTokenTTL)
	require.True(t, opts.TokensValidFrom.Equal(time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)))
	require.Equal(t, 90*time.Minute, opts.SessionTTL)
	require.Equal(t, "/upload/=http://127.0.0.1:8082", opts.PassthroughRoutes)
	require.EqualValues(t, 20<<20, opts.PassthroughMaxBody)
}

func TestForkFlags_FromFlags(t *testing.T) {
	clearForkEnv(t)

	opts := runWithArgs(t, "--password-with-oidc", "--password-rate-limit", "3", "--session-ttl", "1d")
	require.True(t, opts.PasswordWithOIDC)
	require.Equal(t, 3, opts.PasswordRateLimit)
	require.Equal(t, 24*time.Hour, opts.SessionTTL)
}

func TestForkFlags_Invalid(t *testing.T) {
	cases := []struct {
		name  string
		flags forkFlags
		want  string
	}{
		{name: "rate limit not a number", flags: forkFlags{passwordRateLimit: "five"}, want: "PASSWORD_RATE_LIMIT"},
		{name: "negative rate limit", flags: forkFlags{passwordRateLimit: "-1"}, want: "PASSWORD_RATE_LIMIT"},
		{name: "access token ttl", flags: forkFlags{passwordRateLimit: "5", accessTokenTTL: "soon", refreshTokenTTL: "30d"}, want: "ACCESS_TOKEN_TTL"},
		{name: "refresh token ttl", flags: forkFlags{passwordRateLimit: "5", accessTokenTTL: "24h", refreshTokenTTL: "0d"}, want: "REFRESH_TOKEN_TTL"},
		{name: "tokens valid from", flags: forkFlags{passwordRateLimit: "5", accessTokenTTL: "24h", refreshTokenTTL: "30d", tokensValidFrom: "25-09-2026"}, want: "TOKENS_GELDIG_VANAF"},
		{name: "session ttl", flags: forkFlags{passwordRateLimit: "5", accessTokenTTL: "24h", refreshTokenTTL: "30d", sessionTTL: "forever"}, want: "SESSION_TTL"},
		{name: "passthrough max body", flags: forkFlags{passwordRateLimit: "5", accessTokenTTL: "24h", refreshTokenTTL: "30d", sessionTTL: "12h", passthroughBody: "12 megabyte"}, want: "PASSTHROUGH_MAX_BODY"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.flags.options()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}

func TestParseTTL(t *testing.T) {
	valid := map[string]time.Duration{
		"24h":    24 * time.Hour,
		"90m":    90 * time.Minute,
		"1h30m":  90 * time.Minute,
		"30d":    30 * 24 * time.Hour,
		" 7d ":   7 * 24 * time.Hour,
		"3600s":  time.Hour,
		"720h0m": 720 * time.Hour,
	}
	for in, want := range valid {
		got, err := parseTTL(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}

	for _, in := range []string{"", "abc", "0", "0s", "-1h", "1.5d", "-2d", "d"} {
		_, err := parseTTL(in)
		require.Error(t, err, in)
	}
}

func TestParseByteSize(t *testing.T) {
	valid := map[string]int64{
		"1048576": 1 << 20,
		"12MB":    12 << 20,
		"12mb":    12 << 20,
		"12M":     12 << 20,
		"512KB":   512 << 10,
		"1GB":     1 << 30,
		"100B":    100,
		" 5 MB ":  5 << 20,
	}
	for in, want := range valid {
		got, err := parseByteSize(in)
		require.NoError(t, err, in)
		require.Equal(t, want, got, in)
	}

	for _, in := range []string{"", "0", "-1", "MB", "1.5MB", "12TB", "abc", "99999999999999999999"} {
		_, err := parseByteSize(in)
		require.Error(t, err, in)
	}
}
