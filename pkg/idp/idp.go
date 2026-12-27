package idp

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/token/jwt"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/utils"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
)

type IDPRouter struct {
	repo               repository.Repository
	privKey            *rsa.PrivateKey
	logger             *zap.Logger
	externalURL        string
	hasher             fosite.Hasher
	provider           fosite.OAuth2Provider
	signer             *jwt.DefaultSigner
	authRouter         *auth.AuthRouter
	consentTitle       string
	consentDescription string
}

func NewIDPRouter(
	repo repository.Repository,
	privKey *rsa.PrivateKey,
	logger *zap.Logger,
	externalURL string,
	secret []byte,
	authRouter *auth.AuthRouter,
) (*IDPRouter, error) {
	hasher := &fosite.BCrypt{
		Config: &fosite.Config{
			HashCost: bcrypt.DefaultCost,
		},
	}
	config := &fosite.Config{
		GlobalSecret:                   secret,
		AccessTokenLifespan:            24 * time.Hour,
		RefreshTokenLifespan:           30 * 24 * time.Hour,
		RefreshTokenScopes:             []string{},
		AccessTokenIssuer:              externalURL,
		EnforcePKCE:                    true,
		EnforcePKCEForPublicClients:    true,
		EnablePKCEPlainChallengeMethod: false,
		ScopeStrategy:                  fosite.HierarchicScopeStrategy,
		MinParameterEntropy:            fosite.MinParameterEntropy,
		ClientSecretsHasher:            hasher,
	}
	provider, signer := customCompose(config, repo, privKey)

	return &IDPRouter{
		repo:        repo,
		privKey:     privKey,
		logger:      logger,
		externalURL: externalURL,
		hasher:      hasher,
		provider:    provider,
		signer:      signer,
		authRouter:  authRouter,
	}, nil
}

// SetConsentPageText configures optional text shown alongside authorization details.
func (a *IDPRouter) SetConsentPageText(title, description string) {
	a.consentTitle = title
	a.consentDescription = description
}

func customCompose(config *fosite.Config, storage any, key any) (fosite.OAuth2Provider, *jwt.DefaultSigner) {
	keyGetter := func(context.Context) (any, error) { return key, nil }
	signer := &jwt.DefaultSigner{GetPrivateKey: keyGetter}

	provider := compose.Compose(
		config,
		storage,
		&compose.CommonStrategy{
			CoreStrategy:               compose.NewOAuth2JWTStrategy(keyGetter, compose.NewOAuth2HMACStrategy(config), config),
			OpenIDConnectTokenStrategy: compose.NewOpenIDConnectStrategy(keyGetter, config),
			Signer:                     signer,
		},
		compose.OAuth2AuthorizeExplicitFactory,
		compose.OAuth2RefreshTokenGrantFactory,
		compose.OAuth2TokenIntrospectionFactory,
		compose.OAuth2PKCEFactory,
	)
	return provider, signer
}

const (
	AuthorizationEndpoint            = "/.idp/auth"
	AuthorizationReturnEndpoint      = "/.idp/auth/:ar_id"
	TokenEndpoint                    = "/.idp/token"
	IntrospectionEndpoint            = "/.idp/introspect"
	RegistrationEndpoint             = "/.idp/register"
	OauthAuthorizationServerEndpoint = "/.well-known/oauth-authorization-server"
	JWKSEndpoint                     = "/.well-known/jwks.json"
	sessionKeyCompletedAuthorizes    = "idp_completed_authorizations"
)

// authorizeReplayWindow is how long a completed authorization can be
// replayed to the same browser session. Some clients and browsers submit
// the confirmation form a second time shortly after completion (see
// #167); within this window the duplicate request receives the original
// redirect again instead of an error. The authorization code itself
// stays single-use at the token endpoint.
const authorizeReplayWindow = 30 * time.Second

// maxCompletedAuthorizations bounds the replay records kept in the
// session cookie; see rememberCompletedAuthorization.
const maxCompletedAuthorizations = 10

func (a *IDPRouter) SetupRoutes(router gin.IRouter) {
	router.GET(AuthorizationEndpoint, a.handleAuth)
	router.GET(AuthorizationReturnEndpoint, a.authRouter.RequireAuth(), a.handleAuthorizationReturnForm)
	router.POST(AuthorizationReturnEndpoint, a.authRouter.RequireAuth(), a.handleAuthorizationReturn)
	router.POST(TokenEndpoint, a.handleToken)
	router.POST(IntrospectionEndpoint, a.handleIntrospect)
	router.POST(RegistrationEndpoint, a.handleRegister)
	router.GET(OauthAuthorizationServerEndpoint, a.handleOauthAuthorizationServer)
	router.GET(JWKSEndpoint, a.handleJWKS)
}

// singleValuedOAuthParameters are the OAuth and OpenID Connect request
// parameters that carry a single value. RFC 6749 Section 3.1 says request
// parameters must not be included more than once; "resource" (RFC 8707)
// and "audience" may repeat, and parameters not listed here are left
// alone.
var singleValuedOAuthParameters = []string{
	"acr_values",
	"assertion",
	"auth_req_id",
	"claims",
	"claims_locales",
	"client_assertion",
	"client_assertion_type",
	"client_id",
	"client_secret",
	"code",
	"code_challenge",
	"code_challenge_method",
	"code_verifier",
	"device_code",
	"display",
	"grant_type",
	"id_token_hint",
	"login_hint",
	"max_age",
	"nonce",
	"password",
	"prompt",
	"redirect_uri",
	"refresh_token",
	"registration",
	"request",
	"request_uri",
	"response_mode",
	"response_type",
	"scope",
	"state",
	"token",
	"token_type_hint",
	"ui_locales",
	"username",
}

func parseRequestForm(r *http.Request) error {
	if err := r.ParseMultipartForm(1 << 20); err != nil && err != http.ErrNotMultipart {
		return err
	}
	return nil
}

func validateSingleValuedOAuthParameters(form url.Values) error {
	for _, name := range singleValuedOAuthParameters {
		if len(form[name]) > 1 {
			return fmt.Errorf("parameter %q must not be included more than once", name)
		}
	}
	return nil
}

func (a *IDPRouter) handleAuth(c *gin.Context) {
	ctx := c.Request.Context()

	if err := parseRequestForm(c.Request); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": "Unable to parse HTTP request."})
		return
	}
	if err := validateSingleValuedOAuthParameters(c.Request.Form); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"error": "invalid_request", "error_description": err.Error()})
		return
	}

	// RFC 6749 makes state RECOMMENDED, not REQUIRED, but fosite enforces
	// minimum entropy (8 chars). Generate a server-side state for clients
	// that omit it (e.g., MCP Inspector, Cursor CLI) so they can complete
	// the OAuth flow. The generated state is echoed back in the redirect;
	// clients that didn't send state will simply ignore it.
	if c.Request.URL.Query().Get("state") == "" {
		state, err := utils.GenerateState()
		if err != nil {
			a.provider.WriteAuthorizeError(ctx, c.Writer, nil, fosite.ErrServerError.WithWrap(err))
			return
		}
		q := c.Request.URL.Query()
		q.Set("state", state)
		c.Request.URL.RawQuery = q.Encode()
		c.Request.Form.Set("state", state)
	}

	ar, err := a.provider.NewAuthorizeRequest(ctx, c.Request)
	if err != nil {
		a.provider.WriteAuthorizeError(ctx, c.Writer, ar, err)
		return
	}

	if err := a.repo.CreateAuthorizeRequest(ctx, ar); err != nil {
		a.logger.Error("Failed to create authorize requester", zap.Error(err))
		a.provider.WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrServerError.WithWrap(err))
		return
	}
	// Bind the request to this browser with a cookie of its own. A shared
	// list in the session cookie lost entries whenever a client opened
	// several authorization requests at once.
	if err := a.authRouter.Flows().SetAuthorizeRequest(c, ar.GetID()); err != nil {
		a.logger.Error("Failed to save authorize request in session", zap.Error(err))
		_ = a.repo.DeleteAuthorizeRequest(ctx, ar.GetID())
		a.provider.WriteAuthorizeError(ctx, c.Writer, ar, fosite.ErrServerError.WithWrap(err))
		return
	}
	c.Redirect(302, strings.ReplaceAll(AuthorizationReturnEndpoint, ":ar_id", ar.GetID()))
}

func (a *IDPRouter) handleAuthorizationReturnForm(c *gin.Context) {
	ctx := c.Request.Context()
	arID := c.Param("ar_id")
	session := sessions.Default(c)
	if !a.authRouter.Flows().HasAuthorizeRequest(c, arID) {
		if redirectURL, ok := completedAuthorizationRedirect(session, arID); ok {
			c.Redirect(http.StatusSeeOther, redirectURL)
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "invalid authorization session"})
		return
	}

	ar, err := a.repo.GetAuthorizeRequest(ctx, arID)
	if err != nil {
		a.logger.Error("Failed to get authorize requester", zap.Error(err))
		c.AbortWithStatusJSON(500, gin.H{"error": "Internal Server Error"})
		return
	}

	// Show who is asking and where the result will be sent, so a user
	// can recognize a request they did not initiate. Clients can be
	// registered dynamically, so the redirect target is essential
	// information for the user to verify the request.
	var b strings.Builder
	b.WriteString("<!doctype html><html><body>")
	if a.consentTitle != "" {
		fmt.Fprintf(&b, "<h1>%s</h1>", html.EscapeString(a.consentTitle))
	}
	b.WriteString("<p>An application is requesting authorization.</p>")
	if a.consentDescription != "" {
		fmt.Fprintf(&b, "<p>%s</p>", html.EscapeString(a.consentDescription))
	}
	fmt.Fprintf(&b, "<p>Client ID: %s</p>", html.EscapeString(ar.GetClient().GetID()))
	if redirectURI := ar.GetRedirectURI(); redirectURI != nil {
		fmt.Fprintf(&b, "<p>After approval, the authorization result will be sent to: %s</p>", html.EscapeString(redirectURI.String()))
	}
	if scopes := ar.GetRequestedScopes(); len(scopes) > 0 {
		fmt.Fprintf(&b, "<p>Requested scopes: %s</p>", html.EscapeString(strings.Join(scopes, " ")))
	}
	b.WriteString(`<form method="post"><button type="submit">Authorize</button></form></body></html>`)
	c.Data(http.StatusOK, "text/html; charset=utf-8", []byte(b.String()))
}

func (a *IDPRouter) handleAuthorizationReturn(c *gin.Context) {
	ctx := c.Request.Context()
	arID := c.Param("ar_id")
	session := sessions.Default(c)
	if !a.authRouter.Flows().HasAuthorizeRequest(c, arID) {
		if redirectURL, ok := completedAuthorizationRedirect(session, arID); ok {
			c.Redirect(http.StatusSeeOther, redirectURL)
			return
		}
		c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"error": "invalid authorization session"})
		return
	}

	ar, err := a.repo.GetAuthorizeRequest(ctx, arID)
	if err != nil {
		a.logger.Error("Failed to get authorize requester", zap.Error(err))
		c.AbortWithStatusJSON(500, gin.H{"error": "Internal Server Error"})
		return
	}
	defer func() {
		if err := a.repo.DeleteAuthorizeRequest(ctx, arID); err != nil {
			a.logger.Error("Failed to delete authorize requester", zap.Error(err))
		}
	}()

	for _, scope := range ar.GetRequestedScopes() {
		ar.GrantScope(scope)
	}
	ar.GrantAudience(a.externalURL)

	subject := "user"
	if userID, ok := session.Get(auth.SessionKeyUserID).(string); ok && userID != "" {
		subject = userID
	}
	var userInfo map[string]any
	if userInfoJSON, ok := session.Get(auth.SessionKeyUserInfo).(string); ok && userInfoJSON != "" {
		json.Unmarshal([]byte(userInfoJSON), &userInfo)
	}

	jwtSession, err := NewJWTSessionWithKey(a.externalURL, subject, a.privKey, userInfo)
	if err != nil {
		a.logger.With(utils.Err(err)...).Error("Failed to create JWT session", zap.Error(err))
		a.provider.WriteAuthorizeError(ctx, c.Writer, ar, err)
		return
	}

	response, err := a.provider.NewAuthorizeResponse(ctx, ar, jwtSession)
	if err != nil {
		a.logger.With(utils.Err(err)...).Error("Failed to generate authorization response", zap.Error(err))
		a.provider.WriteAuthorizeError(ctx, c.Writer, ar, err)
		return
	}

	// Remember the completed authorization briefly so a duplicate
	// submission from the same session replays this redirect instead of
	// failing (see authorizeReplayWindow). Only the query response mode
	// produces a plain redirect URL to replay.
	if redirectURI := ar.GetRedirectURI(); redirectURI != nil {
		if mode := ar.GetResponseMode(); mode == fosite.ResponseModeQuery || mode == fosite.ResponseModeDefault {
			u := *redirectURI
			q := u.Query()
			for k := range response.GetParameters() {
				q.Set(k, response.GetParameters().Get(k))
			}
			u.RawQuery = q.Encode()
			rememberCompletedAuthorization(session, arID, u.String())
		}
	}

	a.authRouter.Flows().DeleteAuthorizeRequest(c, arID)
	// The replay record is best-effort: failing to persist it (for example
	// when the session cookie is full) must not fail the authorization.
	if err := session.Save(); err != nil {
		a.logger.Error("Failed to save session", zap.Error(err))
	}

	a.provider.WriteAuthorizeResponse(ctx, c.Writer, ar, response)
}

type completedAuthorization struct {
	RedirectURL string `json:"redirect_url"`
	CompletedAt int64  `json:"completed_at"` // unix seconds
}

func completedAuthorizations(session sessions.Session) map[string]completedAuthorization {
	value, ok := session.Get(sessionKeyCompletedAuthorizes).(string)
	if !ok || value == "" {
		return nil
	}
	var entries map[string]completedAuthorization
	if err := json.Unmarshal([]byte(value), &entries); err != nil {
		return nil
	}
	return entries
}

func rememberCompletedAuthorization(session sessions.Session, arID, redirectURL string) {
	entries := completedAuthorizations(session)
	if entries == nil {
		entries = make(map[string]completedAuthorization)
	}
	now := time.Now()
	// Prune entries outside the replay window to keep the session small.
	for id, entry := range entries {
		if now.Sub(time.Unix(entry.CompletedAt, 0)) > authorizeReplayWindow {
			delete(entries, id)
		}
	}
	// Cap the retained entries as well: many completions in quick
	// succession (a client opening several flows at once) would otherwise
	// grow the session cookie past its size limit.
	for len(entries) >= maxCompletedAuthorizations {
		var oldestID string
		var oldestAt int64
		for id, entry := range entries {
			if oldestID == "" || entry.CompletedAt < oldestAt {
				oldestID, oldestAt = id, entry.CompletedAt
			}
		}
		delete(entries, oldestID)
	}
	entries[arID] = completedAuthorization{RedirectURL: redirectURL, CompletedAt: now.Unix()}
	data, _ := json.Marshal(entries)
	session.Set(sessionKeyCompletedAuthorizes, string(data))
}

// completedAuthorizationRedirect returns the redirect URL of a recently
// completed authorization, if arID was completed within the replay window.
func completedAuthorizationRedirect(session sessions.Session, arID string) (string, bool) {
	entry, ok := completedAuthorizations(session)[arID]
	if !ok {
		return "", false
	}
	if time.Since(time.Unix(entry.CompletedAt, 0)) > authorizeReplayWindow {
		return "", false
	}
	return entry.RedirectURL, true
}

func (a *IDPRouter) handleToken(c *gin.Context) {
	ctx := c.Request.Context()

	if err := parseRequestForm(c.Request); err != nil {
		a.provider.WriteAccessError(ctx, c.Writer, nil, fosite.ErrInvalidRequest.WithHint("Unable to parse HTTP body, make sure to send a properly formatted form request body."))
		return
	}
	if err := validateSingleValuedOAuthParameters(c.Request.PostForm); err != nil {
		a.provider.WriteAccessError(ctx, c.Writer, nil, fosite.ErrInvalidRequest.WithHint(err.Error()))
		return
	}
	// The metadata advertises only client_secret_basic, client_secret_post
	// and none, so assertion-based client authentication is not accepted.
	for _, name := range []string{"client_assertion", "client_assertion_type"} {
		if _, ok := c.Request.PostForm[name]; ok {
			a.provider.WriteAccessError(ctx, c.Writer, nil, fosite.ErrInvalidRequest.WithHintf("Parameter %q is not supported.", name))
			return
		}
	}

	session, err := NewJWTSessionWithKey("", "", a.privKey, nil)
	if err != nil {
		a.logger.With(utils.Err(err)...).Error("Failed to create JWT session for token", zap.Error(err))
		a.provider.WriteAccessError(ctx, c.Writer, nil, fosite.ErrServerError.WithWrap(err))
		return
	}

	accessRequest, err := a.provider.NewAccessRequest(ctx, c.Request, session)
	if err != nil {
		a.logger.With(utils.Err(err)...).Error("Failed to create access request", zap.String("grant_type", c.PostForm("grant_type")))
		a.provider.WriteAccessError(ctx, c.Writer, accessRequest, err)
		return
	}

	// For refresh_token grants, fosite restores the session (including the
	// JWT header's "kid") from storage, which can refer to a signing key
	// that no longer exists (e.g., after a key rotation). The token would
	// then be signed with the current key but advertise an old "kid",
	// causing downstream JWKS-based verifiers to fail with "no keys found".
	// Stamp the current signing key's "kid" onto the response session so
	// the minted JWT matches what /.well-known/jwks.json publishes.
	if s, ok := accessRequest.GetSession().(*Session); ok {
		if kid, kidErr := utils.GenerateKeyID(&a.privKey.PublicKey); kidErr == nil {
			if s.JWTHeader == nil {
				s.JWTHeader = &jwt.Headers{}
			}
			if s.JWTHeader.Extra == nil {
				s.JWTHeader.Extra = map[string]any{}
			}
			s.JWTHeader.Extra["kid"] = kid
		} else {
			a.logger.With(utils.Err(kidErr)...).Error("Failed to derive current key ID for token response", zap.Error(kidErr))
			a.provider.WriteAccessError(ctx, c.Writer, accessRequest, fosite.ErrServerError.WithWrap(kidErr))
			return
		}
	}

	response, err := a.provider.NewAccessResponse(ctx, accessRequest)
	if err != nil {
		a.logger.With(utils.Err(err)...).Error("Failed to create access response", zap.String("grant_type", c.PostForm("grant_type")), zap.Error(err))
		a.provider.WriteAccessError(ctx, c.Writer, accessRequest, err)
		return
	}

	a.provider.WriteAccessResponse(ctx, c.Writer, accessRequest, response)
}

func (a *IDPRouter) handleIntrospect(c *gin.Context) {
	ctx := c.Request.Context()
	session, err := NewJWTSessionWithKey("", "", a.privKey, nil)
	if err != nil {
		a.provider.WriteIntrospectionError(ctx, c.Writer, fosite.ErrServerError.WithWrap(err))
		return
	}

	ir, err := a.provider.NewIntrospectionRequest(ctx, c.Request, session)
	if err != nil {
		a.provider.WriteIntrospectionError(ctx, c.Writer, err)
		return
	}

	a.provider.WriteIntrospectionResponse(ctx, c.Writer, ir)
}

type registrationRequest struct {
	ClientName              string   `json:"client_name"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	Scope                   string   `json:"scope"`
	RedirectURIs            []string `json:"redirect_uris"`
}

type registrationResponse struct {
	ClientID                string   `json:"client_id"`
	ClientSecret            string   `json:"client_secret,omitempty"`
	RedirectURIs            []string `json:"redirect_uris"`
	ClientName              string   `json:"client_name"`
	GrantTypes              []string `json:"grant_types"`
	ResponseTypes           []string `json:"response_types"`
	TokenEndpointAuthMethod string   `json:"token_endpoint_auth_method"`
	RegistrationClientURI   string   `json:"registration_client_uri"`
	ClientIDIssuedAt        int64    `json:"client_id_issued_at"`
}

// disallowedRedirectSchemes lists non-HTTP(S) URI schemes that are
// browser-executable, browser-internal, or standard non-OAuth protocols
// and must never be registered as OAuth 2.0 redirect URIs.
var disallowedRedirectSchemes = map[string]struct{}{
	"about":                {},
	"blob":                 {},
	"chrome":               {},
	"chrome-extension":     {},
	"data":                 {},
	"edge":                 {},
	"file":                 {},
	"filesystem":           {},
	"ftp":                  {},
	"ftps":                 {},
	"javascript":           {},
	"mailto":               {},
	"moz-extension":        {},
	"safari-extension":     {},
	"safari-web-extension": {},
	"sms":                  {},
	"tel":                  {},
	"vbscript":             {},
	"view-source":          {},
	"ws":                   {},
	"wss":                  {},
}

// validateRedirectURI validates dynamically registered redirect URIs:
//   - https URLs with a non-empty host
//   - http URLs on loopback hosts for native apps (RFC 8252 Section 7.3)
//   - private-use custom URI schemes for native apps (RFC 8252 Section 7.1),
//     excluding dangerous browser and non-OAuth schemes
//
// Fragments are rejected per RFC 6749 Section 3.1.2.
func validateRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() {
		return fmt.Errorf("redirect_uri %q is not an absolute URI", raw)
	}
	if u.Fragment != "" || strings.Contains(raw, "#") {
		return fmt.Errorf("redirect_uri %q must not contain a fragment", raw)
	}

	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		if u.Hostname() == "" {
			return fmt.Errorf("redirect_uri %q is not an absolute URL with a host", raw)
		}
		return nil
	case "http":
		if !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("redirect_uri %q must use https (http is allowed only for loopback hosts)", raw)
		}
		return nil
	default:
		if _, disallowed := disallowedRedirectSchemes[scheme]; disallowed {
			return fmt.Errorf("redirect_uri %q uses a disallowed scheme %q", raw, scheme)
		}
		if u.Opaque != "" {
			return fmt.Errorf("redirect_uri %q must not be an opaque URI", raw)
		}
		// RFC 8252 Section 7.1 permits both authority form (e.g., app://host/callback)
		// and single-slash path form (e.g., com.example.app:/oauth2redirect/callback).
		if u.Host != "" {
			if u.Hostname() == "" {
				return fmt.Errorf("redirect_uri %q has an empty host", raw)
			}
			return nil
		}
		if strings.HasPrefix(u.Path, "/") && strings.Trim(u.Path, "/") != "" {
			return nil
		}
		return fmt.Errorf("redirect_uri %q must include a host or non-root path", raw)
	}
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (a *IDPRouter) handleRegister(c *gin.Context) {
	ctx := c.Request.Context()

	var req registrationRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		c.JSON(400, gin.H{"error": "invalid_request", "error_description": err.Error()})
		return
	}

	// RFC 7591 §2: apply server-side defaults for omitted optional fields, so
	// the persisted client and the registration response are spec-compliant.
	// Strict clients (e.g. LM Studio's Zod schema) reject null/empty values
	// here; any caller-supplied values are preserved verbatim.
	if len(req.GrantTypes) == 0 {
		req.GrantTypes = []string{"authorization_code"}
	}
	if len(req.ResponseTypes) == 0 {
		req.ResponseTypes = []string{"code"}
	}
	if req.TokenEndpointAuthMethod == "" {
		req.TokenEndpointAuthMethod = "client_secret_basic"
	}

	for _, redirectURI := range req.RedirectURIs {
		if err := validateRedirectURI(redirectURI); err != nil {
			c.JSON(400, gin.H{"error": "invalid_redirect_uri", "error_description": err.Error()})
			return
		}
	}

	clientID, err := utils.GenerateClientID()
	if err != nil {
		a.logger.Error("Failed to generate client ID", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}

	var clientSecret string
	var hashedSecret []byte
	isPublic := req.TokenEndpointAuthMethod == "none"

	if !isPublic {
		// Generate client secret for confidential clients
		clientSecret, err = utils.GenerateClientSecret()
		if err != nil {
			a.logger.Error("Failed to generate client secret", zap.Error(err))
			c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
			return
		}

		hashedSecret, err = a.hasher.Hash(ctx, []byte(clientSecret))
		if err != nil {
			a.logger.Error("Failed to hash client secret", zap.Error(err))
			c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
			return
		}
	}

	client := &fosite.DefaultClient{
		ID:            clientID,
		Secret:        hashedSecret,
		RedirectURIs:  req.RedirectURIs,
		GrantTypes:    req.GrantTypes,
		ResponseTypes: req.ResponseTypes,
		Scopes:        strings.Fields(req.Scope),
		Audience:      []string{a.externalURL},
		Public:        isPublic,
	}
	if err := a.repo.RegisterClient(ctx, client); err != nil {
		a.logger.Error("Failed to register client", zap.String("client_id", clientID), zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}

	registrationClientURI, err := url.JoinPath(RegistrationEndpoint, clientID)
	if err != nil {
		a.logger.Error("Failed to create registration client URI", zap.String("client_id", clientID), zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}

	response := registrationResponse{
		ClientID:                clientID,
		RedirectURIs:            req.RedirectURIs,
		ClientName:              req.ClientName,
		GrantTypes:              req.GrantTypes,
		ResponseTypes:           req.ResponseTypes,
		TokenEndpointAuthMethod: req.TokenEndpointAuthMethod,
		RegistrationClientURI:   registrationClientURI,
		ClientIDIssuedAt:        time.Now().Unix(),
	}

	if !isPublic {
		response.ClientSecret = clientSecret
	}

	c.JSON(201, response)
}

type authorizationServerResponse struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RegistrationEndpoint              string   `json:"registration_endpoint"`
	ScopesSupported                   []string `json:"scopes_supported"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
}

func (a *IDPRouter) handleOauthAuthorizationServer(c *gin.Context) {
	authorizationEndpoint, err := url.JoinPath(a.externalURL, AuthorizationEndpoint)
	if err != nil {
		a.logger.Error("Failed to create authorization endpoint URL", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}
	tokenEndpoint, err := url.JoinPath(a.externalURL, TokenEndpoint)
	if err != nil {
		a.logger.Error("Failed to create token endpoint URL", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}
	registrationEndpoint, err := url.JoinPath(a.externalURL, RegistrationEndpoint)
	if err != nil {
		a.logger.Error("Failed to create registration endpoint URL", zap.Error(err))
		c.JSON(500, gin.H{"error": "server_error", "error_description": err.Error()})
		return
	}

	res := &authorizationServerResponse{
		Issuer:                            a.externalURL,
		AuthorizationEndpoint:             authorizationEndpoint,
		TokenEndpoint:                     tokenEndpoint,
		RegistrationEndpoint:              registrationEndpoint,
		ScopesSupported:                   []string{},
		ResponseTypesSupported:            []string{"code"},
		ResponseModesSupported:            []string{"query"},
		GrantTypesSupported:               []string{"authorization_code", "refresh_token"},
		TokenEndpointAuthMethodsSupported: []string{"client_secret_basic", "client_secret_post", "none"},
		CodeChallengeMethodsSupported:     []string{"S256"},
	}
	c.JSON(200, res)
}

type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwks struct {
	Keys []jwk `json:"keys"`
}

func (a *IDPRouter) handleJWKS(c *gin.Context) {
	publicKey := &a.privKey.PublicKey

	// Convert RSA public key components to base64url
	nBytes := publicKey.N.Bytes()
	eBytes := big.NewInt(int64(publicKey.E)).Bytes()

	n := base64.RawURLEncoding.EncodeToString(nBytes)
	e := base64.RawURLEncoding.EncodeToString(eBytes)

	keyID, err := utils.GenerateKeyID(&a.privKey.PublicKey)
	if err != nil {
		a.logger.Error("Failed to generate key ID for JWKS", zap.Error(err))
		c.JSON(500, gin.H{"error": "failed to generate key ID"})
		return
	}

	k := jwk{
		Kty: "RSA",
		Use: "sig",
		Kid: keyID,
		Alg: "RS256",
		N:   n,
		E:   e,
	}

	ks := jwks{Keys: []jwk{k}}
	c.JSON(200, ks)
}

func NewJWTSessionWithKey(iss string, subject string, privateKey *rsa.PrivateKey, userInfo map[string]any) (*Session, error) {
	keyID, err := utils.GenerateKeyID(&privateKey.PublicKey)
	if err != nil {
		return nil, err
	}
	var extra map[string]any
	if userInfo != nil {
		extra = map[string]any{"userinfo": userInfo}
	}
	return &Session{
		DefaultSession: &fosite.DefaultSession{
			Username: subject,
			Subject:  subject,
		},
		JWTClaims: &jwt.JWTClaims{
			Issuer:    iss,
			Subject:   subject,
			Audience:  []string{},
			ExpiresAt: time.Now().Add(time.Hour),
			IssuedAt:  time.Now(),
			NotBefore: time.Now(),
			Extra:     extra,
		},
		JWTHeader: &jwt.Headers{
			Extra: map[string]any{
				"kid": keyID,
			},
		},
	}, nil
}

type Session struct {
	*fosite.DefaultSession
	JWTClaims *jwt.JWTClaims
	JWTHeader *jwt.Headers
}

func (s *Session) GetJWTClaims() jwt.JWTClaimsContainer {
	return s.JWTClaims
}

func (s *Session) GetJWTHeader() *jwt.Headers {
	return s.JWTHeader
}

func (s *Session) Clone() fosite.Session {
	if s == nil {
		return nil
	}

	clone := &Session{
		DefaultSession: &fosite.DefaultSession{
			Username:  s.DefaultSession.Username,
			Subject:   s.DefaultSession.Subject,
			ExpiresAt: s.DefaultSession.ExpiresAt,
		},
		JWTClaims: &jwt.JWTClaims{
			Issuer:    s.JWTClaims.Issuer,
			Subject:   s.JWTClaims.Subject,
			Audience:  s.JWTClaims.Audience,
			ExpiresAt: s.JWTClaims.ExpiresAt,
			IssuedAt:  s.JWTClaims.IssuedAt,
			NotBefore: s.JWTClaims.NotBefore,
			Extra:     s.JWTClaims.Extra,
		},
		JWTHeader: &jwt.Headers{
			Extra: make(map[string]any),
		},
	}

	for k, v := range s.JWTHeader.Extra {
		clone.JWTHeader.Extra[k] = v
	}

	return clone
}
