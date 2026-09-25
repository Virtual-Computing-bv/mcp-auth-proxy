package mcpproxy

import (
	"context"
	"crypto/rsa"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/blendle/zapdriver"
	"github.com/gin-contrib/sessions"
	"github.com/gin-contrib/sessions/cookie"
	ginzap "github.com/gin-contrib/zap"
	"github.com/gin-gonic/gin"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/backend"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/idp"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/passthrough"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/proxy"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/tlsreload"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/utils"
	"go.uber.org/zap"
	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
)

var ServerShutdownTimeout = 5 * time.Second

// Timeouts for every http.Server the proxy starts. Without a header timeout a
// client that sends its request headers slowly (slowloris) holds a connection
// and a goroutine for as long as it likes. There is deliberately no
// ReadTimeout or WriteTimeout: MCP streams responses over SSE and passthrough
// uploads may take long, and both would be cut off.
var (
	ServerReadHeaderTimeout = 10 * time.Second
	ServerIdleTimeout       = 2 * time.Minute
)

// sessionCookieIdle is how long the browser keeps the session cookie after
// its last use (the cookie's Max-Age), as upstream. SESSION_TTL caps it.
const sessionCookieIdle = 10 * time.Minute

var newProxyRouter = proxy.NewProxyRouter

func Run(
	listen string,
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
	opts Options,
) error {
	// SIGTERM is what docker stop and systemd send. Without it the Go
	// runtime exits at once and the stdio backend dies mid-request instead
	// of getting the graceful stop in backend.ProxyBackend.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	parsedExternalURL, err := url.Parse(externalURL)
	if err != nil {
		return fmt.Errorf("failed to parse external URL: %w", err)
	}
	if parsedExternalURL.Path != "" && parsedExternalURL.Path != "/" {
		return fmt.Errorf("external URL must not have a path, got: %s", parsedExternalURL.Path)
	}
	parsedExternalURL.Path = "/"
	externalURL = parsedExternalURL.String()

	if (tlsCertFile == "") != (tlsKeyFile == "") {
		return fmt.Errorf("both TLS certificate and key files must be provided together")
	}
	var manualTLS bool
	if tlsCertFile != "" && tlsKeyFile != "" {
		manualTLS = true
	}
	if manualTLS && tlsHost != "" {
		return fmt.Errorf("tlsHost cannot be used when TLS certificate and key files are provided")
	}
	if !manualTLS && !autoTLS && tlsHost != "" {
		return fmt.Errorf("tlsHost requires automatic TLS; remove noAutoTLS or provide certificate files instead")
	}

	if err := os.MkdirAll(dataPath, os.ModePerm); err != nil {
		return fmt.Errorf("failed to create data directory: %w", err)
	}

	var secret []byte
	if envSecret := os.Getenv("AUTH_HMAC_SECRET"); envSecret != "" {
		secret, err = utils.SecretFromBase64(envSecret)
		if err != nil {
			return fmt.Errorf("failed to parse AUTH_HMAC_SECRET environment variable: %w", err)
		}
	} else {
		secret, err = utils.LoadOrGenerateSecret(path.Join(dataPath, "secret"))
		if err != nil {
			return fmt.Errorf("failed to load or generate secret: %w", err)
		}
	}

	var config zap.Config
	if os.Getenv("MODE") == "debug" {
		gin.SetMode(gin.DebugMode)
		config = zap.NewDevelopmentConfig()
	} else {
		gin.SetMode(gin.ReleaseMode)
		config = zapdriver.NewProductionConfig()
	}
	logger, err := config.Build()
	if err != nil {
		return fmt.Errorf("failed to build logger: %w", err)
	}

	// Validated before the backend starts, so a typo fails fast.
	var passthroughRoutes []passthrough.Route
	if opts.PassthroughRoutes != "" {
		passthroughRoutes, err = passthrough.ParseRoutes(opts.PassthroughRoutes)
		if err != nil {
			return fmt.Errorf("invalid PASSTHROUGH_ROUTES: %w", err)
		}
	}

	if len(proxyTarget) == 0 {
		return fmt.Errorf("proxy target must be specified")
	}
	var be backend.Backend
	var beHandler http.Handler
	if proxyURL, err := url.Parse(proxyTarget[0]); err == nil && (proxyURL.Scheme == "http" || proxyURL.Scheme == "https") {
		var err error
		be, err = backend.NewTransparentBackend(logger, proxyURL, trustedProxy)
		if err != nil {
			return fmt.Errorf("failed to create transparent backend: %w", err)
		}
		beHandler, err = be.Run(ctx)
		if err != nil {
			return fmt.Errorf("failed to create transparent backend: %w", err)
		}
	} else {
		be = backend.NewProxyBackend(logger, proxyTarget)
		beHandler, err = be.Run(ctx)
		if err != nil {
			return fmt.Errorf("failed to create proxy backend: %w", err)
		}
	}

	// Convert headers slice to map and integrate bearer token
	proxyHeadersMap := http.Header{}
	for _, header := range proxyHeaders {
		parts := strings.SplitN(header, ":", 2)
		if len(parts) != 2 || strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" {
			return fmt.Errorf("invalid proxy header format: %s", header)
		}
		proxyHeadersMap.Add(strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1]))
	}

	// Add bearer token as Authorization header if provided
	if proxyBearerToken != "" {
		if proxyHeadersMap.Get("Authorization") != "" {
			logger.Warn("Authorization header already set, overwriting with bearer token")
		}
		proxyHeadersMap.Set("Authorization", "Bearer "+proxyBearerToken)
	}

	var repo repository.Repository
	switch backend := strings.ToLower(repositoryBackend); backend {
	case "", "local":
		repo, err = repository.NewKVSRepository(path.Join(dataPath, "db"), "mcp-oauth-proxy")
		if err != nil {
			return fmt.Errorf("failed to create repository: %w", err)
		}
	case "sqlite":
		if repositoryDSN == "" {
			return fmt.Errorf("repository DSN must be provided for sqlite backend")
		}
		repo, err = repository.NewSQLRepository("sqlite", repositoryDSN)
		if err != nil {
			return fmt.Errorf("failed to create repository: %w", err)
		}
	case "postgres", "postgresql":
		if repositoryDSN == "" {
			return fmt.Errorf("repository DSN must be provided for postgres backend")
		}
		repo, err = repository.NewSQLRepository("postgres", repositoryDSN)
		if err != nil {
			return fmt.Errorf("failed to create repository: %w", err)
		}
	case "mysql":
		if repositoryDSN == "" {
			return fmt.Errorf("repository DSN must be provided for mysql backend")
		}
		repo, err = repository.NewSQLRepository("mysql", repositoryDSN)
		if err != nil {
			return fmt.Errorf("failed to create repository: %w", err)
		}
	default:
		return fmt.Errorf("unsupported repository backend: %s", repositoryBackend)
	}
	defer func() {
		if err := repo.Close(); err != nil {
			logger.Warn("failed to close repository", zap.Error(err))
		}
	}()

	var privKey *rsa.PrivateKey
	if envKey := os.Getenv("JWT_PRIVATE_KEY"); envKey != "" {
		privKey, err = utils.PrivateKeyFromPEM(envKey)
		if err != nil {
			return fmt.Errorf("failed to parse JWT_PRIVATE_KEY environment variable: %w", err)
		}
	} else {
		privKey, err = utils.LoadOrGeneratePrivateKey(path.Join(dataPath, "private_key.pem"))
		if err != nil {
			return fmt.Errorf("failed to load or generate private key: %w", err)
		}
	}
	var providers []auth.Provider

	// Add Google provider if configured
	if googleClientID != "" && googleClientSecret != "" {
		googleProvider, err := auth.NewGoogleProvider(externalURL, googleClientID, googleClientSecret, googleAllowedUsers, googleAllowedWorkspaces)
		if err != nil {
			return fmt.Errorf("failed to create Google provider: %w", err)
		}
		providers = append(providers, googleProvider)
	}

	// Add GitHub provider if configured
	if githubClientID != "" && githubClientSecret != "" {
		githubProvider, err := auth.NewGithubProvider(githubURL, githubAPIURL, githubClientID, githubClientSecret, externalURL, githubAllowedUsers, githubAllowedOrgs)
		if err != nil {
			return fmt.Errorf("failed to create GitHub provider: %w", err)
		}
		providers = append(providers, githubProvider)
	}

	// Add OIDC provider if configured
	if oidcConfigurationURL != "" && (oidcClientID == "" || oidcClientSecret == "") {
		// Without this line a half-finished OIDC setup silently leaves the
		// password as the only login, while the operator believes OIDC is on.
		logger.Warn("OIDC_CONFIGURATION_URL is set but OIDC_CLIENT_ID or OIDC_CLIENT_SECRET is missing; OIDC login is disabled")
	}
	if oidcConfigurationURL != "" && oidcClientID != "" && oidcClientSecret != "" {
		oidcProvider, err := auth.NewOIDCProvider(
			oidcConfigurationURL,
			oidcScopes,
			oidcUserIDField,
			oidcProviderName,
			externalURL,
			oidcClientID,
			oidcClientSecret,
			oidcAllowedUsers,
			oidcAllowedUsersGlob,
			oidcAllowedAttributes,
			oidcAllowedAttributesGlob,
			oidcPrompt,
		)
		if err != nil {
			return fmt.Errorf("failed to create OIDC provider: %w", err)
		}
		providers = append(providers, oidcProvider)
	}

	passwordHashes, passwordIgnored, err := passwordHashesFor(password, passwordHash, len(providers) > 0, opts.PasswordWithOIDC)
	if err != nil {
		return err
	}
	if passwordIgnored {
		logger.Warn("PASSWORD/PASSWORD_HASH is ignored because an external login provider (OIDC, Google or GitHub) is configured; set PASSWORD_MET_OIDC=1 to keep password login next to it")
	} else if len(passwordHashes) > 0 && len(providers) > 0 {
		logger.Warn("Password login is enabled next to an external login provider (PASSWORD_MET_OIDC); the shared password bypasses the provider's MFA and allowlist")
	}

	// Collect the top-level userinfo keys that are actually needed so the
	// session cookie doesn't store the entire provider response.
	userInfoFields := userInfoFieldsFromConfig(oidcUserIDField, headerMapping)

	authRouter, err := auth.NewAuthRouter(passwordHashes, noProviderAutoSelect, userInfoFields, providers...)
	if err != nil {
		return fmt.Errorf("failed to create auth router: %w", err)
	}
	authRouter.SetPasswordRateLimit(opts.PasswordRateLimit, time.Minute)
	sessionTTL := opts.SessionTTL
	if sessionTTL <= 0 {
		sessionTTL = auth.DefaultSessionTTL
	}
	authRouter.SetSessionPolicy(sessionTTL, opts.TokensValidFrom, logger)
	if !opts.TokensValidFrom.IsZero() {
		if opts.TokensValidFrom.After(time.Now()) {
			// Until then every new login is refused as well.
			logger.Warn("TOKENS_GELDIG_VANAF lies in the future; all tokens, including new ones, are refused until then", zap.Time("tokens_valid_from", opts.TokensValidFrom))
		} else {
			logger.Info("Refusing tokens from logins before TOKENS_GELDIG_VANAF", zap.Time("tokens_valid_from", opts.TokensValidFrom))
		}
	}
	idpRouter, err := idp.NewIDPRouterWithPolicy(repo, privKey, logger, externalURL, secret, authRouter, idp.TokenPolicy{
		AccessTokenLifespan:  opts.AccessTokenTTL,
		RefreshTokenLifespan: opts.RefreshTokenTTL,
		ValidFrom:            opts.TokensValidFrom,
	})
	if err != nil {
		return fmt.Errorf("failed to create IDP router: %w", err)
	}
	proxyRouter, err := newProxyRouter(externalURL, beHandler, &privKey.PublicKey, proxyHeadersMap, httpStreamingOnly, forwardAuthorizationHeader, headerMapping, headerMappingBase)
	if err != nil {
		return fmt.Errorf("failed to create proxy router: %w", err)
	}
	proxyRouter.SetTokensValidFrom(opts.TokensValidFrom)

	router := gin.New()
	router.SetTrustedProxies(trustedProxy)

	router.GET("/healthz", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	router.Use(ginzap.Ginzap(logger, time.RFC3339, true))
	router.Use(ginzap.CustomRecoveryWithZap(logger, true, func(c *gin.Context, err any) {
		if err == http.ErrAbortHandler {
			c.Abort()
			return
		}
		c.AbortWithStatus(http.StatusInternalServerError)
	}))
	store := newSessionStore(secret, sessionTTL, sessionCookieSecure(parsedExternalURL))
	router.Use(sessions.Sessions("session", store))
	authRouter.SetupRoutes(router)
	idpRouter.SetupRoutes(router)
	proxyRouter.SetupRoutes(router)

	// Passthrough routes sit in front of the whole router: no session, no
	// token check and no request log (upload links carry a token in the
	// path). The target does its own authorization.
	var handler http.Handler = router
	if len(passthroughRoutes) > 0 {
		handler, err = passthrough.New(passthroughRoutes, opts.PassthroughMaxBody, trustedProxy, logger, router)
		if err != nil {
			return fmt.Errorf("failed to create passthrough routes: %w", err)
		}
		for _, rt := range passthroughRoutes {
			logger.Info("Passthrough route without authentication", zap.String("prefix", rt.Prefix), zap.String("target", rt.Target.String()))
		}
	}

	var tlsHostDetected bool
	if autoTLS && !manualTLS &&
		tlsHost == "" &&
		parsedExternalURL.Scheme == "https" &&
		parsedExternalURL.Host != "localhost" {
		tlsHost = parsedExternalURL.Host
		tlsHostDetected = true
	}

	exit := make(chan struct{}, 3)
	var wg sync.WaitGroup
	errs := []error{}
	lock := sync.Mutex{}

	if manualTLS {
		certReloader, err := tlsreload.NewFileReloader(tlsCertFile, tlsKeyFile, logger)
		if err != nil {
			return fmt.Errorf("failed to prepare TLS certificate reloader: %w", err)
		}

		logger.Info("Starting server with provided TLS certificate")
		httpServer := newHTTPServer(listen, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if host == "" {
				host = r.URL.Host
			}
			target := "https://" + host + r.RequestURI
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		}))
		httpsServer := newHTTPServer(tlsListen, handler)
		httpsServer.TLSConfig = &tls.Config{GetCertificate: certReloader.GetCertificate}
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := httpServer.ListenAndServe()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			logger.Debug("HTTP server closed")
			exit <- struct{}{}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
			defer shutdownCancel()
			if shutdownErr := httpServer.Shutdown(shutdownCtx); shutdownErr != nil {
				logger.Warn("HTTP server shutdown error", zap.Error(shutdownErr))
			}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := httpsServer.ListenAndServeTLS("", "")
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			logger.Debug("HTTPS server closed")
			exit <- struct{}{}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
			defer shutdownCancel()
			if shutdownErr := httpsServer.Shutdown(shutdownCtx); shutdownErr != nil {
				logger.Warn("HTTPS server shutdown error", zap.Error(shutdownErr))
			}
		}()
	} else if tlsHost != "" {
		if !tlsAcceptTOS {
			if tlsHostDetected {
				return errors.New("TLS host is auto-detected, but tlsAcceptTOS is not set to true. Please agree to the TOS or set noAutoTLS to true")
			}
			return errors.New("TLS is enabled, but tlsAcceptTOS is not set to true. Please explicitly agree to the TOS")
		}

		m := autocert.Manager{
			Prompt: func(tosURL string) bool {
				return tlsAcceptTOS
			},
			HostPolicy: autocert.HostWhitelist(tlsHost),
			Cache:      autocert.DirCache(path.Join(dataPath, "certs")),
			Client: &acme.Client{
				DirectoryURL: tlsDirectoryURL,
			},
		}

		httpServer := newHTTPServer(listen, m.HTTPHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if host == "" {
				host = r.URL.Host
			}
			target := "https://" + host + r.RequestURI
			http.Redirect(w, r, target, http.StatusMovedPermanently)
		})))
		httpsServer := newHTTPServer(tlsListen, handler)
		httpsServer.TLSConfig = m.TLSConfig()
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := httpServer.ListenAndServe()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			logger.Debug("HTTP server closed")
			exit <- struct{}{}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
			defer shutdownCancel()
			if shutdownErr := httpServer.Shutdown(shutdownCtx); shutdownErr != nil {
				logger.Warn("HTTP server shutdown error", zap.Error(shutdownErr))
			}
		}()

		wg.Add(1)
		go func() {
			defer wg.Done()
			err := httpsServer.ListenAndServeTLS("", "")
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			logger.Debug("HTTPS server closed")
			exit <- struct{}{}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
			defer shutdownCancel()
			if shutdownErr := httpsServer.Shutdown(shutdownCtx); shutdownErr != nil {
				logger.Warn("HTTPS server shutdown error", zap.Error(shutdownErr))
			}
		}()
	} else {
		httpServer := newHTTPServer(listen, handler)
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := httpServer.ListenAndServe()
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			exit <- struct{}{}
		}()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-ctx.Done()
			shutdownCtx, shutdownCancel := context.WithTimeout(context.Background(), ServerShutdownTimeout)
			defer shutdownCancel()
			if shutdownErr := httpServer.Shutdown(shutdownCtx); shutdownErr != nil {
				logger.Warn("HTTP server shutdown error", zap.Error(shutdownErr))
			}
		}()
	}

	if be != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := be.Wait(); err != nil && !errors.Is(ctx.Err(), context.Canceled) {
				lock.Lock()
				errs = append(errs, err)
				lock.Unlock()
			}
			logger.Debug("proxy backend closed")
			exit <- struct{}{}
		}()
	}

	if manualTLS || tlsHost != "" {
		logger.Info("Starting server", zap.Strings("listen", []string{listen, tlsListen}))
	} else {
		logger.Info("Starting server", zap.Strings("listen", []string{listen}))
	}
	<-exit
	stop()
	// The shutdown goroutines are part of wg as well: returning earlier ends
	// the process while in-flight requests, which the backend is still
	// answering during its graceful stop, have not been written out yet.
	wg.Wait()
	return errors.Join(errs...)
}

func sessionCookieSecure(externalURL *url.URL) bool {
	return externalURL.Scheme == "https"
}

// newHTTPServer returns an http.Server with the proxy's connection timeouts.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: ServerReadHeaderTimeout,
		IdleTimeout:       ServerIdleTimeout,
	}
}

// newSessionStore returns the cookie store for browser sessions.
//
// The cookie's Max-Age only tells the browser when to drop it. The server
// side has its own limit in the securecookie codec, and gin-contrib's
// Options does not touch it, so upstream kept gorilla's default of 30 days:
// a cookie copied out of the browser stayed valid that long, and every save
// renewed it. MaxAge sets the codec limit (and Max-Age) to ttl; Options then
// sets the shorter Max-Age for the browser, so the order matters. The login
// itself is bounded by ttl as well, in auth.AuthRouter.RequireAuth, because
// the codec's timestamp moves with every save.
func newSessionStore(secret []byte, ttl time.Duration, secure bool) cookie.Store {
	// At least one second: a MaxAge of 0 means "no limit" to the codec and
	// "session cookie" to the browser.
	seconds := func(d time.Duration) int { return max(1, int(d/time.Second)) }
	store := cookie.NewStore(secret)
	if codec, ok := store.(interface{ MaxAge(int) }); ok {
		codec.MaxAge(seconds(ttl))
	}
	store.Options(sessions.Options{
		Path:     "/",
		MaxAge:   seconds(min(ttl, sessionCookieIdle)),
		HttpOnly: true,
		Secure:   secure,
		SameSite: http.SameSiteLaxMode,
	})
	return store
}

// userInfoFieldsFromConfig extracts the top-level userinfo keys referenced
// by the OIDC user-ID field and the header mapping. JSON pointers like
// "/email" or "/preferred_username" yield "email" or "preferred_username".
func userInfoFieldsFromConfig(oidcUserIDField string, headerMapping map[string]string) []string {
	seen := map[string]struct{}{}
	add := func(pointer string) {
		pointer = strings.TrimPrefix(pointer, "/")
		if i := strings.IndexByte(pointer, '/'); i != -1 {
			pointer = pointer[:i]
		}
		if pointer != "" {
			seen[pointer] = struct{}{}
		}
	}
	add(oidcUserIDField)
	for pointer := range headerMapping {
		add(pointer)
	}
	fields := make([]string, 0, len(seen))
	for k := range seen {
		fields = append(fields, k)
	}
	return fields
}
