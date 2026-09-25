package auth

import "slices"

// Reauthorizer is implemented by providers whose allowlist can be applied
// again without the IdP, based on what the token remembers about the user.
// The IDP uses it when a refresh token is redeemed, so that a change to the
// allowlist also reaches users who are already connected.
type Reauthorizer interface {
	Reauthorize(userID string, userInfo map[string]any) bool
}

// Reauthorize reports whether a grant that userID obtained earlier through
// providerType is still acceptable under the current configuration, and if
// not, why. providerType is the value stored under SessionKeyProvider; it is
// empty for grants issued before the proxy recorded it.
//
// Refresh tokens otherwise renew themselves for as long as the client keeps
// using them, so without this check a user removed from the allowlist (or a
// password that has since been switched off) would keep access for weeks.
func (a *AuthRouter) Reauthorize(providerType, userID string, userInfo map[string]any) (bool, string) {
	if providerType == "" {
		providerType = a.guessProviderType(userID)
		if providerType == "" {
			return true, ""
		}
	}

	if providerType == PasswordProvider {
		if len(a.passwordHash) == 0 {
			return false, "password login is disabled"
		}
		return true, ""
	}

	for _, p := range a.providers {
		if p.Type() != providerType {
			continue
		}
		if r, ok := p.(Reauthorizer); ok && !r.Reauthorize(userID, userInfo) {
			return false, "user is no longer allowed by " + p.Name()
		}
		return true, ""
	}
	return false, "login provider " + providerType + " is no longer configured"
}

// guessProviderType derives the login method of a grant that predates
// SessionKeyProvider. It only answers when there is no doubt; otherwise the
// grant is left alone, as it was before this check existed.
func (a *AuthRouter) guessProviderType(userID string) string {
	if userID == PasswordUserID {
		return PasswordProvider
	}
	if len(a.providers) == 1 {
		return a.providers[0].Type()
	}
	return ""
}

// Reauthorize applies OIDC_ALLOWED_USERS and OIDC_ALLOWED_USERS_GLOB again to
// a user who logged in earlier. The attribute rules (OIDC_ALLOWED_ATTRIBUTES
// and _GLOB) cannot be re-evaluated, because the claims they test are not
// kept in the token; when such rules are configured, a user who no longer
// matches the user lists is given the benefit of the doubt. Use
// TOKENS_GELDIG_VANAF to cut such users off.
func (p *oidcProvider) Reauthorize(userID string, _ map[string]any) bool {
	hasAttributeRules := len(p.allowedAttributes) > 0 || len(p.allowedAttributesGlob) > 0
	if len(p.allowedUsers) == 0 && len(p.allowedUsersGlob) == 0 {
		return true
	}
	if slices.Contains(p.allowedUsers, userID) {
		return true
	}
	for _, g := range p.allowedUsersGlob {
		if g.Match(userID) {
			return true
		}
	}
	return hasAttributeRules
}
