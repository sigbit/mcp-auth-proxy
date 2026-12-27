package idp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v3"
	josejwt "github.com/go-jose/go-jose/v3/jwt"
	"github.com/ory/fosite"
	"github.com/ory/fosite/compose"
	"github.com/ory/fosite/handler/oauth2"
	"github.com/ory/fosite/handler/rfc7523"
)

const (
	// Short, because removing a subject does not revoke tokens already issued.
	jwtBearerAccessTokenLifespan = time.Hour

	// upstreamIssuerClaim tells apart equal subjects of different issuers.
	upstreamIssuerClaim = "upstream_iss"

	issuerKeysTTL = time.Hour
	// issuerRefetchInterval stops assertions with made-up key IDs from
	// turning into a stream of requests to the issuer.
	issuerRefetchInterval = time.Minute
	issuerMaxResponseSize = 1 << 20
)

// EnableJWTBearer turns on the RFC 7523 JWT bearer grant. allowedSubjects maps
// each trusted issuer to the exact subjects that may obtain a token.
func (a *IDPRouter) EnableJWTBearer(allowedSubjects map[string][]string) error {
	keys := issuerKeyStorage{}
	for issuer, subjects := range allowedSubjects {
		if err := validateIssuerURL(issuer); err != nil {
			return err
		}
		keys[issuer] = &trustedIssuer{url: issuer, subjects: subjects}
	}

	config := jwtBearerConfig{Config: a.config, externalURL: a.externalURL}
	a.config.TokenEndpointHandlers.Append(&jwtBearerHandler{
		Handler: &rfc7523.Handler{
			Storage: keys,
			Config:  config,
			HandleHelper: &oauth2.HandleHelper{
				AccessTokenStrategy: compose.NewOAuth2JWTStrategy(a.signer.GetPrivateKey, compose.NewOAuth2HMACStrategy(a.config), a.config),
				AccessTokenStorage:  a.repo,
				Config:              config,
			},
		},
		externalURL: a.externalURL,
	})
	a.jwtBearerEnabled = true
	return nil
}

// jwtBearerConfig overrides the shared fosite config for this grant only.
type jwtBearerConfig struct {
	*fosite.Config
	externalURL string
}

func (c jwtBearerConfig) GetAccessTokenLifespan(context.Context) time.Duration {
	return jwtBearerAccessTokenLifespan
}

// GetTokenURLs returns the accepted assertion audiences. The external URL is
// normalized to end in a slash, which clients commonly leave out.
func (c jwtBearerConfig) GetTokenURLs(context.Context) []string {
	base := strings.TrimRight(c.externalURL, "/")
	return []string{base, base + "/"}
}

// The assertion itself authenticates the workload.
func (c jwtBearerConfig) GetGrantTypeJWTBearerCanSkipClientAuth(context.Context) bool { return true }

func (c jwtBearerConfig) GetGrantTypeJWTBearerIDOptional(context.Context) bool { return true }

type jwtBearerHandler struct {
	*rfc7523.Handler
	externalURL string
}

func (h *jwtBearerHandler) HandleTokenEndpointRequest(ctx context.Context, request fosite.AccessRequester) error {
	if err := h.Handler.HandleTokenEndpointRequest(ctx, request); err != nil {
		return err
	}
	req, ok := request.(*fosite.AccessRequest)
	if !ok {
		return fosite.ErrServerError.WithDebugf("unexpected request type %T", request)
	}
	session, ok := req.GetSession().(*Session)
	if !ok {
		return fosite.ErrServerError.WithDebugf("unexpected session type %T", req.GetSession())
	}
	// fosite sets the subject on DefaultSession only, but the access token is
	// built from JWTClaims.
	session.JWTClaims.Subject = session.GetSubject()
	session.Username = session.GetSubject()
	// The assertion was verified above; fosite does not expose its claims.
	assertion, err := josejwt.ParseSigned(req.GetRequestForm().Get("assertion"))
	if err != nil {
		return fosite.ErrServerError.WithWrap(err)
	}
	var claims josejwt.Claims
	if err := assertion.UnsafeClaimsWithoutVerification(&claims); err != nil {
		return fosite.ErrServerError.WithWrap(err)
	}
	session.JWTClaims.Extra = map[string]any{upstreamIssuerClaim: claims.Issuer}
	// fosite grants every audience of the assertion. Keep only this server's,
	// so the token is not valid for the assertion's other audiences.
	req.GrantedAudience = fosite.Arguments{h.externalURL}
	return nil
}

// issuerKeyStorage implements rfc7523.RFC7523KeyStorage, keyed by issuer.
type issuerKeyStorage map[string]*trustedIssuer

func (s issuerKeyStorage) GetPublicKey(_ context.Context, issuer, subject, keyID string) (*jose.JSONWebKey, error) {
	set, err := s.keys(issuer, subject, keyID)
	if err != nil {
		return nil, err
	}
	if keys := set.Key(keyID); len(keys) > 0 {
		return &keys[0], nil
	}
	return nil, fmt.Errorf("issuer %q has no key %q", issuer, keyID)
}

func (s issuerKeyStorage) GetPublicKeys(_ context.Context, issuer, subject string) (*jose.JSONWebKeySet, error) {
	return s.keys(issuer, subject, "")
}

// keys checks the allowlist before any request is made to the issuer.
func (s issuerKeyStorage) keys(issuer, subject, keyID string) (*jose.JSONWebKeySet, error) {
	trusted, ok := s[issuer]
	if !ok || !slices.Contains(trusted.subjects, subject) {
		return nil, fmt.Errorf("subject %q of issuer %q is not allowed", subject, issuer)
	}
	return trusted.keySet(keyID)
}

// GetPublicKeyScopes grants no scopes; the proxy does not use them.
func (s issuerKeyStorage) GetPublicKeyScopes(context.Context, string, string, string) ([]string, error) {
	return nil, nil
}

// IsJWTUsed allows reuse until expiry: Kubernetes pods present the same
// projected token until it rotates, and RFC 7523 makes jti tracking optional.
func (s issuerKeyStorage) IsJWTUsed(context.Context, string) (bool, error) { return false, nil }

func (s issuerKeyStorage) MarkJWTUsedForTime(context.Context, string, time.Time) error { return nil }

type trustedIssuer struct {
	url      string
	subjects []string

	// mu is held during fetches, so a slow issuer delays only its own workloads.
	mu          sync.Mutex
	set         *jose.JSONWebKeySet
	fetchedAt   time.Time
	attemptedAt time.Time
}

// keySet returns the issuer's keys, refetching them when they are stale or do
// not include keyID.
func (i *trustedIssuer) keySet(keyID string) (*jose.JSONWebKeySet, error) {
	i.mu.Lock()
	defer i.mu.Unlock()

	fresh := i.set != nil && time.Since(i.fetchedAt) < issuerKeysTTL
	if fresh && (keyID == "" || len(i.set.Key(keyID)) > 0) {
		return i.set, nil
	}

	err := errors.New("keys were requested too recently")
	if time.Since(i.attemptedAt) >= issuerRefetchInterval {
		i.attemptedAt = time.Now()
		var set *jose.JSONWebKeySet
		if set, err = fetchIssuerKeys(i.url); err == nil {
			i.set, i.fetchedAt = set, time.Now()
			return set, nil
		}
	}
	if fresh {
		return i.set, nil
	}
	return nil, fmt.Errorf("failed to get keys of issuer %q: %w", i.url, err)
}

// issuerHTTPClient is not tied to the incoming request, so a client that
// disconnects cannot abort a fetch that other workloads depend on.
var issuerHTTPClient = &http.Client{
	Timeout: 10 * time.Second,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("too many redirects")
		}
		return validateIssuerURL(req.URL.String())
	},
}

func fetchIssuerKeys(issuer string) (*jose.JSONWebKeySet, error) {
	var discovery struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := getIssuerJSON(strings.TrimRight(issuer, "/")+"/.well-known/openid-configuration", &discovery); err != nil {
		return nil, err
	}
	if discovery.Issuer != issuer {
		return nil, fmt.Errorf("discovery document is for issuer %q", discovery.Issuer)
	}
	if err := validateIssuerURL(discovery.JWKSURI); err != nil {
		return nil, err
	}

	var set jose.JSONWebKeySet
	if err := getIssuerJSON(discovery.JWKSURI, &set); err != nil {
		return nil, err
	}
	// IsPublic is false for symmetric keys, which must never verify assertions.
	set.Keys = slices.DeleteFunc(set.Keys, func(k jose.JSONWebKey) bool {
		return !k.IsPublic() || k.Use == "enc"
	})
	return &set, nil
}

func getIssuerJSON(location string, out any) error {
	resp, err := issuerHTTPClient.Get(location)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: %s", location, resp.Status)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, issuerMaxResponseSize)).Decode(out)
}

// validateIssuerURL applies the same rule as redirect URIs: https, or http on
// loopback hosts.
func validateIssuerURL(raw string) error {
	if validateRedirectURI(raw) != nil {
		return fmt.Errorf("JWT bearer issuer URL %q must use https (http is allowed only for loopback hosts)", raw)
	}
	return nil
}
