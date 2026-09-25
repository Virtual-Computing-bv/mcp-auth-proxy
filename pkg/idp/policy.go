package idp

import (
	"github.com/ory/fosite"
	"go.uber.org/zap"
)

// checkGrant runs after fosite has validated a token request and before any
// token is issued.
//
//   - Every grant type: the login behind the request must not predate
//     TokenPolicy.ValidFrom. The grant time is the iat of the session, which
//     is set at login and carried unchanged through every refresh.
//   - Refresh tokens: the user must still be allowed by the current
//     configuration (auth.AuthRouter.Reauthorize). Without this a refresh
//     token keeps renewing itself for REFRESH_TOKEN_TTL after the user was
//     removed from OIDC_ALLOWED_USERS or the password was switched off.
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

	if grantType != "refresh_token" || a.authRouter == nil || sess == nil {
		return nil
	}
	if ok, reason := a.authRouter.Reauthorize(providerType, subject, userInfo); !ok {
		return refuse(reason)
	}
	return nil
}
