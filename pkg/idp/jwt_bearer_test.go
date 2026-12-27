package idp

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-jose/go-jose/v3"
	"github.com/golang-jwt/jwt/v5"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/auth"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/proxy"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

const (
	jwtBearerExternalURL = "https://mcp.example.com/"
	jwtBearerGrant       = "urn:ietf:params:oauth:grant-type:jwt-bearer"
)

type testIssuer struct {
	*httptest.Server
	key     *rsa.PrivateKey
	keyID   atomic.Value
	fetches atomic.Int32
}

func newTestIssuer(t *testing.T) *testIssuer {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	i := &testIssuer{key: key}
	i.keyID.Store("key-1")
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": i.URL, "jwks_uri": i.URL + "/jwks"})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		i.fetches.Add(1)
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{
			{Key: &key.PublicKey, KeyID: i.keyID.Load().(string), Algorithm: "RS256", Use: "sig"},
			{Key: []byte("symmetric-key-that-must-be-ignored"), KeyID: "oct", Algorithm: "HS256", Use: "sig"},
		}})
	})
	i.Server = httptest.NewServer(mux)
	t.Cleanup(i.Close)
	return i
}

func signAssertion(t *testing.T, method jwt.SigningMethod, key any, keyID string, claims jwt.MapClaims) string {
	token := jwt.NewWithClaims(method, claims)
	if keyID != "" {
		token.Header["kid"] = keyID
	}
	signed, err := token.SignedString(key)
	require.NoError(t, err)
	return signed
}

func newJWTBearerRouter(t *testing.T, allowed map[string][]string) *gin.Engine {
	repo, err := repository.NewKVSRepository(filepath.Join(t.TempDir(), "test.db"), "test")
	require.NoError(t, err)
	t.Cleanup(func() { repo.Close() })
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	secret := sha256.Sum256([]byte("test_secret"))
	authRouter, err := auth.NewAuthRouter(zap.NewNop(), nil, false, nil, auth.NewFlowCookies(secret[:], false))
	require.NoError(t, err)
	idpRouter, err := NewIDPRouter(repo, key, zap.NewNop(), jwtBearerExternalURL, secret[:], authRouter)
	require.NoError(t, err)
	if allowed != nil {
		require.NoError(t, idpRouter.EnableJWTBearer(allowed))
	}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Seen-Issuer", r.Header.Get("X-Issuer"))
		w.WriteHeader(http.StatusNoContent)
	})
	mapping := map[string]string{"/upstream_iss": "X-Issuer"}
	proxyRouter, err := proxy.NewProxyRouter(jwtBearerExternalURL, backend, &key.PublicKey, nil, false, false, mapping, "/")
	require.NoError(t, err)

	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.POST(TokenEndpoint, idpRouter.handleToken)
	router.GET(OauthAuthorizationServerEndpoint, idpRouter.handleOauthAuthorizationServer)
	proxyRouter.SetupRoutes(router)
	return router
}

func exchangeAssertion(t *testing.T, router http.Handler, assertion string) (int, map[string]any) {
	form := url.Values{"grant_type": {jwtBearerGrant}, "assertion": {assertion}}
	req := httptest.NewRequest(http.MethodPost, TokenEndpoint, nil)
	req.PostForm, req.Form = form, form
	w := httptest.NewRecorder()
	router.ServeHTTP(w, req)
	var body map[string]any
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
	return w.Code, body
}

func TestJWTBearerGrant(t *testing.T) {
	a, b := newTestIssuer(t), newTestIssuer(t)
	router := newJWTBearerRouter(t, map[string][]string{a.URL: {"agent"}, b.URL: {"runner"}})

	claims := func(change func(jwt.MapClaims)) jwt.MapClaims {
		now := time.Now()
		c := jwt.MapClaims{
			"iss": a.URL, "sub": "agent", "aud": jwtBearerExternalURL, "jti": "same-id",
			"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(10 * time.Minute).Unix(),
		}
		if change != nil {
			change(c)
		}
		return c
	}
	sign := func(change func(jwt.MapClaims)) string {
		return signAssertion(t, jwt.SigningMethodRS256, a.key, "key-1", claims(change))
	}
	set := func(name string, value any) func(jwt.MapClaims) {
		return func(c jwt.MapClaims) { c[name] = value }
	}
	fromB := func(c jwt.MapClaims) { c["iss"], c["sub"] = b.URL, "runner" }

	accepted := []struct{ name, assertion, subject string }{
		{"first issuer", sign(nil), "agent"},
		{"same assertion again", sign(nil), "agent"},
		{"second issuer", signAssertion(t, jwt.SigningMethodRS256, b.key, "key-1", claims(fromB)), "runner"},
		{"audience without trailing slash", sign(set("aud", "https://mcp.example.com")), "agent"},
		{"other audiences are dropped", sign(set("aud", []string{jwtBearerExternalURL, "https://other.example"})), "agent"},
		{"no key ID", signAssertion(t, jwt.SigningMethodRS256, a.key, "", claims(nil)), "agent"},
	}
	for _, tt := range accepted {
		t.Run("accepts "+tt.name, func(t *testing.T) {
			status, body := exchangeAssertion(t, router, tt.assertion)
			require.Equal(t, http.StatusOK, status, body)
			require.NotContains(t, body, "refresh_token")

			accessToken := body["access_token"].(string)
			issued := jwt.MapClaims{}
			_, _, err := jwt.NewParser().ParseUnverified(accessToken, issued)
			require.NoError(t, err)
			require.Equal(t, tt.subject, issued["sub"])
			require.Equal(t, []any{jwtBearerExternalURL}, issued["aud"])
			require.InDelta(t, time.Now().Add(time.Hour).Unix(), issued["exp"], 5)

			req := httptest.NewRequest(http.MethodPost, "/mcp", nil)
			req.Header.Set("Authorization", "Bearer "+accessToken)
			w := httptest.NewRecorder()
			router.ServeHTTP(w, req)
			require.Equal(t, http.StatusNoContent, w.Code)
			require.Equal(t, map[string]string{"agent": a.URL, "runner": b.URL}[tt.subject], w.Header().Get("Seen-Issuer"))
		})
	}

	rejected := []struct{ name, assertion string }{
		{"unknown issuer", sign(set("iss", "https://evil.example"))},
		{"unlisted subject", sign(set("sub", "someone"))},
		{"subject of another issuer", sign(set("sub", "runner"))},
		{"key of another issuer", signAssertion(t, jwt.SigningMethodRS256, a.key, "key-1", claims(fromB))},
		{"key of another issuer without key ID", signAssertion(t, jwt.SigningMethodRS256, a.key, "", claims(fromB))},
		{"wrong audience", sign(set("aud", "https://other.example"))},
		{"no audience", sign(func(c jwt.MapClaims) { delete(c, "aud") })},
		{"expired", sign(set("exp", time.Now().Add(-time.Second).Unix()))},
		{"no expiry", sign(func(c jwt.MapClaims) { delete(c, "exp") })},
		{"lifetime over a day", sign(set("exp", time.Now().Add(48*time.Hour).Unix()))},
		{"HS256 signed with the public key", signAssertion(t, jwt.SigningMethodHS256, a.key.PublicKey.N.Bytes(), "key-1", claims(nil))},
		{"symmetric key from the JWKS", signAssertion(t, jwt.SigningMethodHS256, []byte("symmetric-key-that-must-be-ignored"), "oct", claims(nil))},
		{"alg none", signAssertion(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, "key-1", claims(nil))},
		{"not a JWT", "garbage"},
		{"empty", ""},
	}
	for _, tt := range rejected {
		t.Run("rejects "+tt.name, func(t *testing.T) {
			status, body := exchangeAssertion(t, router, tt.assertion)
			require.Equal(t, http.StatusBadRequest, status, body)
			require.NotContains(t, body, "access_token")
		})
	}
}

func TestJWTBearerGrantAdvertisedOnlyWhenEnabled(t *testing.T) {
	issuer := newTestIssuer(t)
	for _, enabled := range []bool{true, false} {
		var allowed map[string][]string
		if enabled {
			allowed = map[string][]string{issuer.URL: {"agent"}}
		}
		router := newJWTBearerRouter(t, allowed)
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, OauthAuthorizationServerEndpoint, nil))
		var metadata authorizationServerResponse
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &metadata))
		if enabled {
			require.Contains(t, metadata.GrantTypesSupported, jwtBearerGrant)
			continue
		}
		require.NotContains(t, metadata.GrantTypesSupported, jwtBearerGrant)
		status, _ := exchangeAssertion(t, router, signAssertion(t, jwt.SigningMethodRS256, issuer.key, "key-1", jwt.MapClaims{
			"iss": issuer.URL, "sub": "agent", "aud": jwtBearerExternalURL,
			"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		}))
		require.Equal(t, http.StatusBadRequest, status)
	}
}

func TestTrustedIssuerKeyRefresh(t *testing.T) {
	server := newTestIssuer(t)
	issuer := &trustedIssuer{url: server.URL}
	has := func(keyID string) bool {
		set, err := issuer.keySet(keyID)
		require.NoError(t, err)
		return len(set.Key(keyID)) > 0
	}

	require.True(t, has("key-1"))
	server.keyID.Store("key-2")
	for range 5 {
		require.False(t, has("key-2"))
	}
	require.EqualValues(t, 1, server.fetches.Load(), "unknown key IDs must not refetch within the interval")

	issuer.attemptedAt = time.Now().Add(-issuerRefetchInterval)
	require.True(t, has("key-2"))
	require.EqualValues(t, 2, server.fetches.Load())

	// Stale keys are not used when the issuer cannot confirm them.
	server.Close()
	issuer.fetchedAt = time.Now().Add(-issuerKeysTTL)
	issuer.attemptedAt = time.Time{}
	_, err := issuer.keySet("key-2")
	require.Error(t, err)
}

func TestEnableJWTBearerRequiresHTTPS(t *testing.T) {
	for _, issuer := range []string{"http://oidc.example.com", "oidc.example.com", ""} {
		require.Error(t, (&IDPRouter{}).EnableJWTBearer(map[string][]string{issuer: {"agent"}}), issuer)
	}
}

// serviceAccountToken returns a token claiming to be from issuer, signed by signer.
func serviceAccountToken(t *testing.T, signer *testIssuer, issuer, subject string) string {
	now := time.Now()
	return signAssertion(t, jwt.SigningMethodRS256, signer.key, signer.keyID.Load().(string), jwt.MapClaims{
		"iss": issuer, "sub": subject, "aud": jwtBearerExternalURL,
		"iat": now.Unix(), "exp": now.Add(10 * time.Minute).Unix(),
	})
}

// Every cluster uses the same key ID and has a subject named "shared", so only
// the issuer tells them apart. As on EKS, they share a host and differ by path.
func TestJWTBearerManyClusters(t *testing.T) {
	const count = 8
	mux := http.NewServeMux()
	host := httptest.NewServer(mux)
	t.Cleanup(host.Close)

	clusters := make([]*testIssuer, count)
	allowed := map[string][]string{}
	for n := range clusters {
		c := newTestIssuer(t)
		path := fmt.Sprintf("/id/%d", n)
		mux.Handle(path+"/", http.StripPrefix(path, c.Config.Handler))
		c.URL = host.URL + path
		clusters[n] = c
		allowed[c.URL] = []string{"shared", fmt.Sprintf("only-%d", n)}
	}
	router := newJWTBearerRouter(t, allowed)

	// The group returns once all parallel subtests are done.
	t.Run("group", func(t *testing.T) {
		for n, signer := range clusters {
			for m, issuer := range clusters {
				for _, subject := range []string{"shared", fmt.Sprintf("only-%d", n)} {
					t.Run(fmt.Sprintf("signed by %d, issuer %d, %s", n, m, subject), func(t *testing.T) {
						t.Parallel()
						status, body := exchangeAssertion(t, router, serviceAccountToken(t, signer, issuer.URL, subject))
						if n != m {
							require.Equal(t, http.StatusBadRequest, status, body)
							return
						}
						require.Equal(t, http.StatusOK, status, body)
						issued := jwt.MapClaims{}
						_, _, err := jwt.NewParser().ParseUnverified(body["access_token"].(string), issued)
						require.NoError(t, err)
						require.Equal(t, subject, issued["sub"])
						require.Equal(t, issuer.URL, issued["upstream_iss"])
					})
				}
			}
			// Correctly signed, but the subject is allowed only in the next cluster.
			t.Run(fmt.Sprintf("cluster %d, subject of the next one", n), func(t *testing.T) {
				t.Parallel()
				subject := fmt.Sprintf("only-%d", (n+1)%count)
				status, body := exchangeAssertion(t, router, serviceAccountToken(t, signer, signer.URL, subject))
				require.Equal(t, http.StatusBadRequest, status, body)
			})
		}
	})
	for n, c := range clusters {
		require.EqualValues(t, 1, c.fetches.Load(), "cluster %d keys must be fetched once and cached", n)
	}
}

func TestJWTBearerClusterFailuresAreIsolated(t *testing.T) {
	storage := func(issuers ...*testIssuer) issuerKeyStorage {
		s := issuerKeyStorage{}
		for _, i := range issuers {
			s[i.URL] = &trustedIssuer{url: i.URL, subjects: []string{"agent"}}
		}
		return s
	}
	// gate puts handler in front of the issuer.
	gate := func(t *testing.T, i *testIssuer, handler http.HandlerFunc) {
		server := httptest.NewServer(handler)
		t.Cleanup(server.Close)
		i.URL = server.URL
	}
	get := func(s issuerKeyStorage, i *testIssuer, keyID string) error {
		_, err := s.GetPublicKey(t.Context(), i.URL, "agent", keyID)
		return err
	}

	t.Run("one cluster is down, then recovers", func(t *testing.T) {
		healthy, down := newTestIssuer(t), newTestIssuer(t)
		var up atomic.Bool
		gate(t, down, func(w http.ResponseWriter, r *http.Request) {
			if !up.Load() {
				http.Error(w, "down", http.StatusServiceUnavailable)
				return
			}
			down.Config.Handler.ServeHTTP(w, r)
		})
		s := storage(healthy, down)
		require.Error(t, get(s, down, "key-1"))
		require.NoError(t, get(s, healthy, "key-1"))

		up.Store(true)
		s[down.URL].attemptedAt = time.Now().Add(-issuerRefetchInterval)
		require.NoError(t, get(s, down, "key-1"))
	})

	t.Run("a slow cluster does not block others", func(t *testing.T) {
		healthy, slow := newTestIssuer(t), newTestIssuer(t)
		entered, blocked := make(chan struct{}, 2), make(chan struct{})
		release := sync.OnceFunc(func() { close(blocked) })
		gate(t, slow, func(w http.ResponseWriter, r *http.Request) {
			entered <- struct{}{}
			<-blocked
			slow.Config.Handler.ServeHTTP(w, r)
		})
		defer release()
		s := storage(healthy, slow)
		slowResult := make(chan error, 1)
		go func() { slowResult <- get(s, slow, "key-1") }()
		select {
		case <-entered:
		case err := <-slowResult:
			t.Fatalf("the slow cluster was never asked for its keys (result: %v)", err)
		}

		require.NoError(t, get(s, healthy, "key-1"))
		select {
		case err := <-slowResult:
			t.Fatalf("healthy cluster waited for the slow one (slow result: %v)", err)
		default:
		}
		release()
		require.NoError(t, <-slowResult)
	})

	t.Run("key rotation and refetch limits are per cluster", func(t *testing.T) {
		a, b := newTestIssuer(t), newTestIssuer(t)
		s := storage(a, b)
		require.NoError(t, get(s, a, "key-1"))
		require.NoError(t, get(s, b, "key-1"))

		// Unknown key IDs for a use up its refetch, not b's.
		s[a.URL].attemptedAt = time.Now().Add(-issuerRefetchInterval)
		s[b.URL].attemptedAt = time.Now().Add(-issuerRefetchInterval)
		b.keyID.Store("key-2")
		for range 3 {
			require.Error(t, get(s, a, "made-up"))
		}
		require.NoError(t, get(s, b, "key-2"))
		require.Error(t, get(s, b, "key-1"), "rotated-out key")
		require.NoError(t, get(s, a, "key-1"))
		require.EqualValues(t, 2, a.fetches.Load())
		require.EqualValues(t, 2, b.fetches.Load())
	})

	t.Run("a cluster cannot serve another's discovery document", func(t *testing.T) {
		victim, other := newTestIssuer(t), newTestIssuer(t)
		gate(t, other, victim.Config.Handler.ServeHTTP)
		s := storage(victim, other)
		require.ErrorContains(t, get(s, other, "key-1"), "discovery document is for issuer")
		require.NoError(t, get(s, victim, "key-1"))
	})
}

func TestEnableJWTBearerRejectsOneBadIssuerAmongMany(t *testing.T) {
	require.ErrorContains(t, (&IDPRouter{}).EnableJWTBearer(map[string][]string{
		"https://oidc.cluster-a": {"agent"},
		"http://oidc.cluster-b":  {"agent"},
		"https://oidc.cluster-c": {"agent"},
	}), "http://oidc.cluster-b")
}

func TestFetchIssuerKeysRejectsUnsafeResponses(t *testing.T) {
	const insecure = "http://oidc.example.com/jwks"
	discovery := func(jwksURI string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/openid-configuration" {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": "http://" + r.Host, "jwks_uri": jwksURI})
		}
	}
	for name, tc := range map[string]struct {
		handler http.Handler
		want    string
	}{
		"insecure jwks_uri": {discovery(insecure), "must use https"},
		"insecure redirect": {http.RedirectHandler(insecure, http.StatusFound), "must use https"},
		"redirect loop":     {http.RedirectHandler("/again", http.StatusFound), "too many redirects"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(tc.handler)
			t.Cleanup(server.Close)
			_, err := fetchIssuerKeys(server.URL)
			require.ErrorContains(t, err, tc.want)
		})
	}

	t.Run("missing key set", func(t *testing.T) {
		var handler http.Handler
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
		t.Cleanup(server.Close)
		handler = discovery(server.URL + "/jwks")
		_, err := fetchIssuerKeys(server.URL)
		require.ErrorContains(t, err, "404")
	})
}
