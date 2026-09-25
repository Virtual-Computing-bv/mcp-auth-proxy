package main

import (
	"fmt"
	"strconv"
	"strings"

	mcpproxy "github.com/sigbit/mcp-auth-proxy/v2/pkg/mcp-proxy"
	"github.com/spf13/cobra"
)

// forkFlags holds the raw values of the flags added by the Virtual-Computing
// fork. They live in their own file and reach Run as one mcpproxy.Options
// value, so upstream changes to main.go rarely conflict with them.
type forkFlags struct {
	passwordWithOIDC  bool
	passwordRateLimit string
}

func registerForkFlags(cmd *cobra.Command, f *forkFlags) {
	cmd.Flags().BoolVar(&f.passwordWithOIDC, "password-with-oidc", getEnvBoolWithDefault("PASSWORD_MET_OIDC", false), "Keep password login enabled when an external login provider (OIDC, Google, GitHub) is configured. By default PASSWORD and PASSWORD_HASH are ignored as soon as such a provider is active")
	cmd.Flags().StringVar(&f.passwordRateLimit, "password-rate-limit", getEnvWithDefault("PASSWORD_RATE_LIMIT", "5"), "Maximum number of failed password logins per client IP per minute; further attempts get HTTP 429. 0 disables the limit")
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

	return opts, nil
}
