package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/memstore"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
)

type fakeClock struct{ t time.Time }

func (f *fakeClock) now() time.Time          { return f.t }
func (f *fakeClock) advance(d time.Duration) { f.t = f.t.Add(d) }

func newTestLimiter(max int, window time.Duration) (*loginLimiter, *fakeClock) {
	clock := &fakeClock{t: time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)}
	l := newLoginLimiter(max, window)
	l.now = clock.now
	return l, clock
}

func TestLoginLimiter_BlocksAfterMax(t *testing.T) {
	l, clock := newTestLimiter(5, time.Minute)

	for i := 0; i < 5; i++ {
		ok, _ := l.reserve("1.2.3.4")
		require.True(t, ok, "attempt %d should be allowed", i+1)
	}
	clock.advance(20 * time.Second)
	ok, retryAfter := l.reserve("1.2.3.4")
	require.False(t, ok)
	require.Equal(t, 40*time.Second, retryAfter)

	// Other clients have their own budget.
	ok, _ = l.reserve("5.6.7.8")
	require.True(t, ok)

	// After the window the client starts over.
	clock.advance(40 * time.Second)
	ok, _ = l.reserve("1.2.3.4")
	require.True(t, ok)
}

func TestLoginLimiter_ReleaseReturnsSlot(t *testing.T) {
	l, _ := newTestLimiter(2, time.Minute)

	ok, _ := l.reserve("k")
	require.True(t, ok)
	l.release("k") // successful login
	ok, _ = l.reserve("k")
	require.True(t, ok)
	ok, _ = l.reserve("k")
	require.True(t, ok)
	ok, _ = l.reserve("k")
	require.False(t, ok)

	// Releasing an unknown key is harmless.
	l.release("unknown")
}

func TestLoginLimiter_SweepsExpiredEntries(t *testing.T) {
	l, clock := newTestLimiter(1, time.Minute)

	for i := 0; i < 100; i++ {
		l.reserve("10.0.0." + strconv.Itoa(i))
	}
	require.Len(t, l.entries, 100)

	clock.advance(2 * time.Minute)
	l.reserve("10.0.1.1")
	require.Len(t, l.entries, 1)
}

func TestLoginLimiter_MaxKeys(t *testing.T) {
	l, clock := newTestLimiter(5, time.Minute)
	l.maxKeys = 3

	for _, k := range []string{"a", "b", "c"} {
		ok, _ := l.reserve(k)
		require.True(t, ok)
	}
	ok, retryAfter := l.reserve("d")
	require.False(t, ok, "a full table refuses new clients instead of growing")
	require.Equal(t, time.Minute, retryAfter)

	// Known clients keep working, and the table frees up after the window.
	ok, _ = l.reserve("a")
	require.True(t, ok)
	clock.advance(time.Minute)
	ok, _ = l.reserve("d")
	require.True(t, ok)
}

func TestLoginLimiterKey(t *testing.T) {
	cases := map[string]string{
		"203.0.113.7":               "203.0.113.7",
		"::ffff:203.0.113.7":        "203.0.113.7",
		"2001:db8:1:2:3:4:5:6":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::1": "2001:db8:1:2::/64",
		"not-an-ip":                 "not-an-ip",
	}
	for in, want := range cases {
		require.Equal(t, want, loginLimiterKey(in), in)
	}
}

// countBcrypt replaces the bcrypt comparison for the duration of the test and
// returns a pointer to the number of calls.
func countBcrypt(t *testing.T) *atomic.Int64 {
	t.Helper()
	var calls atomic.Int64
	original := compareHashAndPassword
	compareHashAndPassword = func(hash, password []byte) error {
		calls.Add(1)
		return original(hash, password)
	}
	t.Cleanup(func() { compareHashAndPassword = original })
	return &calls
}

func newPasswordRouter(t *testing.T, limit int, trustedProxies []string) *gin.Engine {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte("correct horse"), bcrypt.MinCost)
	require.NoError(t, err)

	authRouter, err := NewAuthRouter([]string{string(hash)}, false, nil)
	require.NoError(t, err)
	authRouter.SetPasswordRateLimit(limit, time.Minute)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	require.NoError(t, router.SetTrustedProxies(trustedProxies))
	router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
	authRouter.SetupRoutes(router)
	return router
}

func postLogin(router http.Handler, remoteAddr, forwardedFor, password string) *httptest.ResponseRecorder {
	form := url.Values{"password": {password}}
	req := httptest.NewRequest(http.MethodPost, LoginEndpoint, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = remoteAddr
	if forwardedFor != "" {
		req.Header.Set("X-Forwarded-For", forwardedFor)
	}
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	return w
}

func TestPasswordLogin_RateLimited(t *testing.T) {
	calls := countBcrypt(t)
	router := newPasswordRouter(t, 5, nil)

	for i := 0; i < 5; i++ {
		w := postLogin(router, "198.51.100.1:1234", "", "wrong")
		require.Equal(t, http.StatusBadRequest, w.Code, "attempt %d", i+1)
	}
	require.EqualValues(t, 5, calls.Load())

	w := postLogin(router, "198.51.100.1:1234", "", "wrong")
	require.Equal(t, http.StatusTooManyRequests, w.Code)
	retryAfter, err := strconv.Atoi(w.Header().Get("Retry-After"))
	require.NoError(t, err)
	require.True(t, retryAfter >= 1 && retryAfter <= 60, "Retry-After = %d", retryAfter)
	require.EqualValues(t, 5, calls.Load(), "a blocked attempt must not run bcrypt")

	// Even the right password waits: otherwise the limit would only slow
	// down wrong guesses and still confirm the right one.
	w = postLogin(router, "198.51.100.1:1234", "", "correct horse")
	require.Equal(t, http.StatusTooManyRequests, w.Code)

	// Another client is not affected.
	w = postLogin(router, "198.51.100.2:1234", "", "correct horse")
	require.Equal(t, http.StatusFound, w.Code)
}

func TestPasswordLogin_SuccessDoesNotUseBudget(t *testing.T) {
	router := newPasswordRouter(t, 2, nil)

	require.Equal(t, http.StatusBadRequest, postLogin(router, "198.51.100.1:1", "", "wrong").Code)
	require.Equal(t, http.StatusFound, postLogin(router, "198.51.100.1:1", "", "correct horse").Code)
	require.Equal(t, http.StatusFound, postLogin(router, "198.51.100.1:1", "", "correct horse").Code)
	require.Equal(t, http.StatusBadRequest, postLogin(router, "198.51.100.1:1", "", "wrong").Code)
	require.Equal(t, http.StatusTooManyRequests, postLogin(router, "198.51.100.1:1", "", "wrong").Code)
}

func TestPasswordLogin_ParallelBurstIsCapped(t *testing.T) {
	calls := countBcrypt(t)
	router := newPasswordRouter(t, 5, nil)

	var wg sync.WaitGroup
	var tooMany atomic.Int64
	for i := 0; i < 30; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if postLogin(router, "198.51.100.9:1", "", "wrong").Code == http.StatusTooManyRequests {
				tooMany.Add(1)
			}
		}()
	}
	wg.Wait()

	require.EqualValues(t, 5, calls.Load(), "parallel requests must not start more bcrypt comparisons than the limit")
	require.EqualValues(t, 25, tooMany.Load())
}

func TestPasswordLogin_ForwardedForOnlyFromTrustedProxy(t *testing.T) {
	t.Run("untrusted peer cannot pick its own key", func(t *testing.T) {
		router := newPasswordRouter(t, 1, nil)
		require.Equal(t, http.StatusBadRequest, postLogin(router, "198.51.100.1:1", "203.0.113.1", "wrong").Code)
		require.Equal(t, http.StatusTooManyRequests, postLogin(router, "198.51.100.1:1", "203.0.113.2", "wrong").Code)
	})

	t.Run("trusted proxy forwards the client IP", func(t *testing.T) {
		router := newPasswordRouter(t, 1, []string{"10.0.0.0/8"})
		require.Equal(t, http.StatusBadRequest, postLogin(router, "10.0.0.5:1", "203.0.113.1", "wrong").Code)
		require.Equal(t, http.StatusTooManyRequests, postLogin(router, "10.0.0.5:1", "203.0.113.1", "wrong").Code)
		require.Equal(t, http.StatusBadRequest, postLogin(router, "10.0.0.5:1", "203.0.113.2", "wrong").Code)
	})
}

func TestPasswordLogin_NoLimitByDefault(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte("pw"), bcrypt.MinCost)
	require.NoError(t, err)
	authRouter, err := NewAuthRouter([]string{string(hash)}, false, nil)
	require.NoError(t, err)

	router := gin.New()
	router.Use(sessions.Sessions("session", memstore.NewStore([]byte("test-secret"))))
	authRouter.SetupRoutes(router)

	for i := 0; i < 10; i++ {
		require.Equal(t, http.StatusBadRequest, postLogin(router, "198.51.100.1:1", "", "wrong").Code)
	}

	authRouter.SetPasswordRateLimit(0, time.Minute)
	require.Nil(t, authRouter.loginLimiter)
}
