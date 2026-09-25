package mcpproxy

import (
	"fmt"
	"time"

	"golang.org/x/crypto/bcrypt"
)

// Options holds the settings added by the Virtual-Computing fork. They are
// grouped in one struct instead of more positional Run parameters so that
// rebasing on upstream stays small. The zero value keeps upstream
// behaviour, except where a field says otherwise.
type Options struct {
	// PasswordWithOIDC keeps password login enabled while an external login
	// provider (OIDC, Google or GitHub) is configured (PASSWORD_MET_OIDC).
	// Off by default: a shared password next to OIDC is a way around the
	// IdP's MFA and per-user identity, and it is easily forgotten after
	// OIDC has been set up. This is the one setting whose zero value
	// changes upstream behaviour.
	PasswordWithOIDC bool

	// PasswordRateLimit is the number of failed password logins allowed per
	// client IP per minute (PASSWORD_RATE_LIMIT). Zero disables the limit.
	PasswordRateLimit int

	// AccessTokenTTL and RefreshTokenTTL override the lifetimes of issued
	// tokens (ACCESS_TOKEN_TTL, REFRESH_TOKEN_TTL). Zero keeps the upstream
	// defaults of 24 hours and 30 days.
	AccessTokenTTL  time.Duration
	RefreshTokenTTL time.Duration

	// TokensValidFrom rejects access tokens, refresh tokens and
	// authorization codes whose login happened before this moment
	// (TOKENS_GELDIG_VANAF): a "revoke everything" switch that keeps the
	// signing key and the registered clients. Zero disables the check.
	TokensValidFrom time.Time

	// SessionTTL is how long a browser login stays usable, counted from the
	// login itself (SESSION_TTL). It bounds the session cookie on the server
	// side, also for a cookie copied out of the browser. Zero means
	// auth.DefaultSessionTTL (12 hours), not upstream's 30 days.
	SessionTTL time.Duration

	// PassthroughRoutes is the raw PASSTHROUGH_ROUTES value, e.g.
	// "/upload/=http://127.0.0.1:8082". Requests under such a prefix skip
	// authentication and go to the loopback target. Empty disables it.
	PassthroughRoutes string

	// PassthroughMaxBody caps request bodies on passthrough routes
	// (PASSTHROUGH_MAX_BODY). Zero uses passthrough.DefaultMaxBody (12 MiB).
	PassthroughMaxBody int64
}

// passwordHashesFor returns the bcrypt hashes that password login accepts.
//
// When an external login provider is active, PASSWORD and PASSWORD_HASH are
// ignored unless passwordWithOIDC is set: otherwise anyone holding the
// shared password skips the IdP, its MFA and its allowlist. ignored reports
// that a configured password was dropped, so the caller can log it.
func passwordHashesFor(password, passwordHash string, hasExternalProvider, passwordWithOIDC bool) (hashes []string, ignored bool, err error) {
	if password == "" && passwordHash == "" {
		return nil, false, nil
	}
	if hasExternalProvider && !passwordWithOIDC {
		return nil, true, nil
	}

	// Handle password argument - generate bcrypt hash if provided
	if password != "" {
		hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
		if err != nil {
			return nil, false, fmt.Errorf("failed to generate password hash: %w", err)
		}
		hashes = append(hashes, string(hash))
	}

	// Handle password-hash argument - use directly if provided
	if passwordHash != "" {
		hashes = append(hashes, passwordHash)
	}
	return hashes, false, nil
}
