package main

import (
	"testing"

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
	for _, key := range []string{"PASSWORD_MET_OIDC", "PASSWORD_RATE_LIMIT"} {
		t.Setenv(key, "")
	}
}

func TestForkFlags_Defaults(t *testing.T) {
	clearForkEnv(t)

	opts := runWithArgs(t)
	require.False(t, opts.PasswordWithOIDC)
	require.Equal(t, 5, opts.PasswordRateLimit)
}

func TestForkFlags_FromEnv(t *testing.T) {
	clearForkEnv(t)
	t.Setenv("PASSWORD_MET_OIDC", "1")
	t.Setenv("PASSWORD_RATE_LIMIT", "0")

	opts := runWithArgs(t)
	require.True(t, opts.PasswordWithOIDC)
	require.Equal(t, 0, opts.PasswordRateLimit)
}

func TestForkFlags_FromFlags(t *testing.T) {
	clearForkEnv(t)

	opts := runWithArgs(t, "--password-with-oidc", "--password-rate-limit", "3")
	require.True(t, opts.PasswordWithOIDC)
	require.Equal(t, 3, opts.PasswordRateLimit)
}

func TestForkFlags_Invalid(t *testing.T) {
	cases := []struct {
		name  string
		flags forkFlags
		want  string
	}{
		{name: "rate limit not a number", flags: forkFlags{passwordRateLimit: "five"}, want: "PASSWORD_RATE_LIMIT"},
		{name: "negative rate limit", flags: forkFlags{passwordRateLimit: "-1"}, want: "PASSWORD_RATE_LIMIT"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := tc.flags.options()
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.want)
		})
	}
}
