package idp

import (
	"github.com/ory/fosite"
	"go.uber.org/zap"
)

// checkGrant runs after fosite has validated a token request and before any
// token is issued.
//
//   - The login behind the request must not predate TokenPolicy.ValidFrom.
//     The grant time is the iat of the session: the login time recorded in
//     the browser session (auth.LoginTime), carried unchanged through every
//     refresh.
//   - The user must still be allowed by the current configuration
//     (auth.AuthRouter.Reauthorize). For refresh tokens this stops a grant
//     from renewing itself for REFRESH_TOKEN_TTL after the user was removed
//     from OIDC_ALLOWED_USERS or the password was switched off. For
//     authorization codes it covers a restart between authorization and
//     token request; the codes survive it in the store.
func (a *IDPRouter) checkGrant(ar fosite.AccessRequester) error {
	var subject, providerType string
	var userInfo map[string]any
	sess, _ := ar.GetSession().(*Session)
	if sess != nil && sess.JWTClaims != nil {
		subject = sess.JWTClaims.Subject
		providerType, _ = sess.JWTClaims.Extra[ClaimAuthProvider].(string)
		userInfo, _ = sess.JWTClaims.Extra["userinfo"].(map[string]any)
	}
	grantType := "authorization_code"
	if ar.GetGrantTypes().ExactOne("refresh_token") {
		grantType = "refresh_token"
	}
	refuse := func(reason string) error {
		a.logger.Info("Refused token request", zap.String("grant_type", grantType), zap.String("subject", subject), zap.String("reason", reason))
		// The client only learns that the grant is gone; the reason is
		// logged. invalid_grant makes OAuth clients start a new
		// authorization instead of retrying the refresh.
		return fosite.ErrInvalidGrant.WithHint("The grant has been revoked. Log in again.")
	}

	if !a.validFrom.IsZero() {
		if sess == nil || sess.JWTClaims == nil || sess.JWTClaims.IssuedAt.IsZero() {
			return refuse("grant has no issue time while TOKENS_GELDIG_VANAF is set")
		}
		if sess.JWTClaims.IssuedAt.Before(a.validFrom) {
			return refuse("grant was issued before TOKENS_GELDIG_VANAF")
		}
	}

	if a.authRouter == nil || sess == nil {
		return nil
	}
	if ok, reason := a.authRouter.Reauthorize(providerType, subject, userInfo); !ok {
		return refuse(reason)
	}
	return nil
}
