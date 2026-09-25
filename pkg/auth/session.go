package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/gin-contrib/sessions"
	"go.uber.org/zap"
)

// SessionKeyAuthAt records when the user logged in, in Unix seconds. The
// cookie codec's own timestamp is no substitute: every authorization saves
// the session again and renews it, so it says when the cookie was last used,
// not when the user last proved who they are.
const SessionKeyAuthAt = "auth_at"

// DefaultSessionTTL is how long a browser login stays usable when
// SESSION_TTL is not set.
const DefaultSessionTTL = 12 * time.Hour

// loginKeys are the session keys that together make up a login.
var loginKeys = []string{SessionKeyAuthorized, SessionKeyUserID, SessionKeyUserInfo, SessionKeyProvider, SessionKeyAuthAt}

// SetSessionPolicy makes RequireAuth check more than the "authorized" flag of
// the session cookie.
//
// Upstream trusted that flag for as long as the cookie decoded, which is
// securecookie's default of 30 days, renewed on every save. A kept cookie
// therefore survived TOKENS_GELDIG_VANAF, a password that was switched off and
// a user removed from the allowlist: a new OAuth authorization with it issued
// fresh tokens without a login, and those tokens passed the cut-off because
// they were new. RequireAuth now also refuses a session
//   - without a login time (from a version that did not record it),
//   - whose login is older than ttl (ttl <= 0: no limit),
//   - whose login predates validFrom (TOKENS_GELDIG_VANAF),
//   - whose user the current configuration no longer accepts (Reauthorize).
//
// The login is then forgotten and the user is sent to the login page. While
// validFrom lies in the future every session is refused with 403 instead,
// because a new login would be refused as well and the redirect would loop.
// The last two rules apply without calling SetSessionPolicy too.
func (a *AuthRouter) SetSessionPolicy(ttl time.Duration, validFrom time.Time, logger *zap.Logger) {
	a.sessionTTL = ttl
	// Whole seconds, like auth_at and the iat claim the IDP compares.
	a.validFrom = validFrom.Truncate(time.Second)
	if logger != nil {
		a.logger = logger
	}
}

// setLogin records a successful login. Keys of an earlier login go first, so
// nothing of a previous user lingers in the session.
func setLogin(session sessions.Session, userID, providerType string) {
	clearLogin(session)
	session.Set(SessionKeyAuthorized, true)
	session.Set(SessionKeyUserID, userID)
	session.Set(SessionKeyProvider, providerType)
	session.Set(SessionKeyAuthAt, time.Now().Unix())
}

// clearLogin forgets the login but keeps the rest of the session, such as
// pending authorization requests and the page to return to.
func clearLogin(session sessions.Session) {
	for _, key := range loginKeys {
		session.Delete(key)
	}
}

// LoginTime returns when the user of session logged in. The IDP uses it as
// the grant time of the tokens it issues, so TOKENS_GELDIG_VANAF is compared
// with the login and not with the authorization that happened to follow it.
func LoginTime(session sessions.Session) (time.Time, bool) {
	authAt, ok := session.Get(SessionKeyAuthAt).(int64)
	if !ok {
		return time.Time{}, false
	}
	return time.Unix(authAt, 0), true
}

// errLoginsSuspended is shown while TOKENS_GELDIG_VANAF lies in the future.
func (a *AuthRouter) errLoginsSuspended() error {
	return fmt.Errorf("logins are refused until %s (TOKENS_GELDIG_VANAF)", a.validFrom.UTC().Format(time.RFC3339))
}

// checkLogin reports why the login in session may no longer be used, or nil
// when it may.
func (a *AuthRouter) checkLogin(session sessions.Session, now time.Time) error {
	authAt, ok := LoginTime(session)
	if !ok {
		return errors.New("the session has no login time")
	}
	if !a.validFrom.IsZero() && authAt.Before(a.validFrom) {
		return errors.New("the login predates TOKENS_GELDIG_VANAF")
	}
	if a.sessionTTL > 0 && now.Sub(authAt) > a.sessionTTL {
		return errors.New("the login is older than SESSION_TTL")
	}
	providerType, _ := session.Get(SessionKeyProvider).(string)
	userID, _ := session.Get(SessionKeyUserID).(string)
	var userInfo map[string]any
	if raw, ok := session.Get(SessionKeyUserInfo).(string); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &userInfo)
	}
	if ok, reason := a.Reauthorize(providerType, userID, userInfo); !ok {
		return errors.New(reason)
	}
	return nil
}
