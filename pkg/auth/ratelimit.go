package auth

import (
	"net/netip"
	"sync"
	"time"
)

// maxLimiterKeys bounds the memory of the login limiter. When this many
// clients are tracked at once, new clients are refused until the window
// passes: under such a distributed attack password login degrades, the
// process does not.
const maxLimiterKeys = 10000

// loginLimiter caps failed password logins per client.
//
// Every attempt reserves a slot before bcrypt runs and only a successful
// login gives its slot back. Counting on reservation instead of on failure
// means a burst of parallel requests cannot start more bcrypt comparisons
// than the limit allows; each one costs tens of milliseconds of CPU and the
// endpoint is reachable without authentication.
type loginLimiter struct {
	mu        sync.Mutex
	max       int
	window    time.Duration
	maxKeys   int
	now       func() time.Time
	entries   map[string]*loginWindow
	lastSweep time.Time
}

type loginWindow struct {
	start time.Time
	count int
}

func newLoginLimiter(max int, window time.Duration) *loginLimiter {
	return &loginLimiter{
		max:     max,
		window:  window,
		maxKeys: maxLimiterKeys,
		now:     time.Now,
		entries: make(map[string]*loginWindow),
	}
}

// reserve takes a slot for key. When key has no slot left it returns false
// and the time until its window ends (for the Retry-After header).
func (l *loginLimiter) reserve(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now()
	l.sweep(now)

	e, ok := l.entries[key]
	if ok && !now.Before(e.start.Add(l.window)) {
		e.start, e.count = now, 0
	}
	if !ok {
		if len(l.entries) >= l.maxKeys {
			return false, l.window
		}
		e = &loginWindow{start: now}
		l.entries[key] = e
	}
	if e.count >= l.max {
		return false, e.start.Add(l.window).Sub(now)
	}
	e.count++
	return true, 0
}

// release returns the slot taken by reserve after a successful login.
func (l *loginLimiter) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.entries[key]; ok && e.count > 0 {
		e.count--
	}
}

// sweep drops expired windows, at most once per window.
func (l *loginLimiter) sweep(now time.Time) {
	if now.Sub(l.lastSweep) < l.window {
		return
	}
	l.lastSweep = now
	for k, e := range l.entries {
		if !now.Before(e.start.Add(l.window)) {
			delete(l.entries, k)
		}
	}
}

// loginLimiterKey groups clients for the limiter. IPv6 clients are grouped
// per /64, because a single host usually controls a whole /64 and could
// otherwise rotate addresses to get a fresh budget on every attempt.
func loginLimiterKey(clientIP string) string {
	addr, err := netip.ParseAddr(clientIP)
	if err != nil {
		return clientIP
	}
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}
