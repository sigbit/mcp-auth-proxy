package auth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/gobwas/glob"
	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"
	"golang.org/x/oauth2"
)

const (
	TestOIDCClientID     = "test-oidc-client-id"
	TestOIDCClientSecret = "test-oidc-client-secret"
	TestOIDCExternalURL  = "http://localhost:8080"
	TestOIDCProviderName = "TestOIDC"
	TestOIDCUserIDField  = "/sub"
)

func setupOIDCTest(allowedUsers []string, userIDField string) (Provider, gin.IRoutes, gin.IRoutes, *httptest.Server) {
	// Setup OIDC configuration server
	configServer := gin.New()
	configServer.GET("/.well-known/openid_configuration", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"authorization_endpoint": "http://localhost:8080/auth",
			"token_endpoint":         "http://localhost:8080/token",
			"userinfo_endpoint":      "http://localhost:8080/userinfo",
		})
	})
	tsConfig := httptest.NewServer(configServer)

	if userIDField == "" {
		userIDField = TestOIDCUserIDField
	}

	p, err := NewOIDCProvider(
		tsConfig.URL+"/.well-known/openid_configuration",
		[]string{"openid", "profile"},
		userIDField,
		TestOIDCProviderName,
		TestOIDCExternalURL,
		TestOIDCClientID,
		TestOIDCClientSecret,
		allowedUsers,
		[]string{},
		nil,
		nil,
		"",
		false,
		[]byte("test-secret"),
	)
	if err != nil {
		panic(err)
	}

	// Setup OAuth2 token endpoint
	oauth := gin.New()
	oauth.POST("/token", func(c *gin.Context) {
		c.JSON(http.StatusOK, gin.H{
			"access_token": "test-access-token",
			"token_type":   "Bearer",
		})
	})
	tsOAuth := httptest.NewServer(oauth)

	// Setup userinfo endpoint
	userinfo := gin.New()
	tsUserinfo := httptest.NewServer(userinfo)

	// Override endpoints in provider
	op := p.(*oidcProvider)
	op.oauth2.Endpoint = oauth2.Endpoint{
		AuthURL:  tsOAuth.URL + "/auth",
		TokenURL: tsOAuth.URL + "/token",
	}
	op.userInfoURL = tsUserinfo.URL + "/userinfo"

	return p, oauth, userinfo, tsConfig
}

func TestOIDCProvider(t *testing.T) {
	p, _, _, tsConfig := setupOIDCTest([]string{}, "")
	defer tsConfig.Close()

	require.Equal(t, p.Name(), TestOIDCProviderName)
	require.Equal(t, p.Type(), "oidc")
	require.Equal(t, p.RedirectURL(), OIDCCallbackEndpoint)
	require.Equal(t, p.AuthURL(), OIDCAuthEndpoint)

	// Check AuthCodeURL
	authCodeURL, err := p.AuthCodeURL("test-state")
	require.NoError(t, err)
	require.NotEmpty(t, authCodeURL)
	authCodeURLObj, err := url.Parse(authCodeURL)
	require.NoError(t, err)
	require.Equal(t, authCodeURLObj.Query().Get("client_id"), TestOIDCClientID)
	require.Equal(t, authCodeURLObj.Query().Get("redirect_uri"), TestOIDCExternalURL+"/.auth/oidc/callback")
	require.Equal(t, authCodeURLObj.Query().Get("response_type"), "code")
	require.Equal(t, authCodeURLObj.Query().Get("state"), "test-state")
	require.Contains(t, authCodeURLObj.Query().Get("scope"), "openid")

	// Check Exchange
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	req, _ := http.NewRequest("GET", "/?state=test-state&code=test-code", nil)
	c.Request = req
	_, err = p.Exchange(c, "invalid-state")
	require.Error(t, err)
	token, err := p.Exchange(c, "test-state")
	require.NoError(t, err)
	require.NotNil(t, token)
	require.Equal(t, token.AccessToken, "test-access-token")
}

func TestOIDCProviderAuthorization(t *testing.T) {
	tc := []struct {
		name         string
		allowedUsers []string
		userIDField  string
		userResp     string
		expect       bool
	}{
		{
			name:         "allow all users",
			allowedUsers: []string{},
			userIDField:  "/sub",
			userResp:     `{"sub": "user1", "name": "Test User"}`,
			expect:       true,
		},
		{
			name:         "allow single user",
			allowedUsers: []string{"user1", "user2"},
			userIDField:  "/sub",
			userResp:     `{"sub": "user1", "name": "Test User"}`,
			expect:       true,
		},
		{
			name:         "deny single user",
			allowedUsers: []string{"user1"},
			userIDField:  "/sub",
			userResp:     `{"sub": "user2", "name": "Test User"}`,
			expect:       false,
		},
		{
			name:         "custom user ID field",
			allowedUsers: []string{"test@example.com"},
			userIDField:  "/email",
			userResp:     `{"sub": "user1", "email": "test@example.com", "email_verified": true, "name": "Test User"}`,
			expect:       true,
		},
		{
			name:         "nested user ID field",
			allowedUsers: []string{"user1"},
			userIDField:  "/profile/username",
			userResp:     `{"sub": "123", "profile": {"username": "user1", "display_name": "Test User"}}`,
			expect:       true,
		},
	}

	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			p, _, userinfo, tsConfig := setupOIDCTest(tt.allowedUsers, tt.userIDField)
			defer tsConfig.Close()

			userinfo.GET("/userinfo", func(c *gin.Context) {
				c.Data(http.StatusOK, "application/json", []byte(tt.userResp))
			})

			// Call the Authorization method
			ok, _, _, err := p.Authorization(context.Background(), &oauth2.Token{AccessToken: "test-access-token"})
			require.NoError(t, err)
			require.Equal(t, tt.expect, ok)
		})
	}
}

func TestOIDCProviderErrors(t *testing.T) {
	t.Run("invalid configuration URL", func(t *testing.T) {
		_, err := NewOIDCProvider(
			"http://invalid-url/.well-known/openid_configuration",
			[]string{"openid"},
			"/sub",
			"TestOIDC",
			TestOIDCExternalURL,
			TestOIDCClientID,
			TestOIDCClientSecret,
			[]string{},
			[]string{},
			nil,
			nil,
			"",
			false,
			[]byte("test-secret"),
		)
		require.Error(t, err)
	})

	t.Run("invalid JSON in configuration", func(t *testing.T) {
		configServer := gin.New()
		configServer.GET("/.well-known/openid_configuration", func(c *gin.Context) {
			c.String(http.StatusOK, "invalid json")
		})
		tsConfig := httptest.NewServer(configServer)
		defer tsConfig.Close()

		_, err := NewOIDCProvider(
			tsConfig.URL+"/.well-known/openid_configuration",
			[]string{"openid"},
			"/sub",
			"TestOIDC",
			TestOIDCExternalURL,
			TestOIDCClientID,
			TestOIDCClientSecret,
			[]string{},
			[]string{},
			nil,
			nil,
			"",
			false,
			[]byte("test-secret"),
		)
		require.Error(t, err)
	})

	t.Run("configuration endpoint error", func(t *testing.T) {
		configServer := gin.New()
		configServer.GET("/.well-known/openid_configuration", func(c *gin.Context) {
			c.JSON(http.StatusBadGateway, gin.H{"error": "server error"})
		})
		tsConfig := httptest.NewServer(configServer)
		defer tsConfig.Close()

		_, err := NewOIDCProvider(
			tsConfig.URL+"/.well-known/openid_configuration",
			[]string{"openid"},
			"/sub",
			"TestOIDC",
			TestOIDCExternalURL,
			TestOIDCClientID,
			TestOIDCClientSecret,
			[]string{},
			[]string{},
			nil,
			nil,
			"",
			false,
			[]byte("test-secret"),
		)
		require.Error(t, err)
		require.Contains(t, err.Error(), "502 Bad Gateway")
	})

	t.Run("missing user ID field", func(t *testing.T) {
		p, _, userinfo, tsConfig := setupOIDCTest([]string{}, "/missing_field")
		defer tsConfig.Close()

		userinfo.GET("/userinfo", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"sub": "user1"})
		})

		ok, _, _, err := p.Authorization(context.Background(), &oauth2.Token{AccessToken: "test-access-token"})
		require.Error(t, err)
		require.False(t, ok)
	})

	t.Run("non-string user ID field", func(t *testing.T) {
		p, _, userinfo, tsConfig := setupOIDCTest([]string{}, "/sub")
		defer tsConfig.Close()

		userinfo.GET("/userinfo", func(c *gin.Context) {
			c.JSON(http.StatusOK, gin.H{"sub": 12345})
		})

		ok, _, _, err := p.Authorization(context.Background(), &oauth2.Token{AccessToken: "test-access-token"})
		require.Error(t, err)
		require.False(t, ok)
	})

	t.Run("userinfo endpoint error", func(t *testing.T) {
		p, _, userinfo, tsConfig := setupOIDCTest([]string{}, "/sub")
		defer tsConfig.Close()

		userinfo.GET("/userinfo", func(c *gin.Context) {
			c.JSON(http.StatusInternalServerError, gin.H{"error": "server error"})
		})

		ok, _, _, err := p.Authorization(context.Background(), &oauth2.Token{AccessToken: "test-access-token"})
		require.Error(t, err)
		require.Contains(t, err.Error(), "500 Internal Server Error")
		require.False(t, ok)
	})
}

func TestOIDCProviderGlobPatterns(t *testing.T) {
	// Setup test server with OIDC configuration
	configServer := gin.New()
	configServer.GET("/.well-known/openid_configuration", func(c *gin.Context) {
		c.JSON(200, map[string]interface{}{
			"authorization_endpoint": "http://localhost/auth",
			"token_endpoint":         "http://localhost/token",
			"userinfo_endpoint":      "http://localhost/userinfo",
		})
	})
	tsConfig := httptest.NewServer(configServer)
	defer tsConfig.Close()

	// Create provider with glob patterns
	p, err := NewOIDCProvider(
		tsConfig.URL+"/.well-known/openid_configuration",
		[]string{"openid", "profile"},
		"/email",
		"TestOIDC",
		TestOIDCExternalURL,
		TestOIDCClientID,
		TestOIDCClientSecret,
		[]string{}, // no exact matches
		[]string{"*@example.com", "admin.*@company.*"},
		nil,
		nil,
		"",
		false,
		[]byte("test-secret"),
	)
	require.NoError(t, err)

	// Test glob matching
	testCases := []struct {
		email    string
		expected bool
	}{
		{"user@example.com", true},         // matches *@example.com
		{"test@example.com", true},         // matches *@example.com
		{"admin.user@company.org", true},   // matches admin.*@company.*
		{"admin.test@company.co.uk", true}, // matches admin.*@company.*
		{"user@other.com", false},          // no match
		{"regular@company.org", false},     // no match (not admin.*)
		{"admin@example.com", true},        // matches *@example.com
	}

	for _, tc := range testCases {
		t.Run(tc.email, func(t *testing.T) {
			// Mock userinfo endpoint
			userServer := gin.New()
			userServer.GET("/userinfo", func(c *gin.Context) {
				c.JSON(200, map[string]interface{}{
					"email": tc.email, "email_verified": true,
				})
			})
			tsUser := httptest.NewServer(userServer)
			defer tsUser.Close()

			// Update provider's userinfo URL for this test
			provider := p.(*oidcProvider)
			provider.userInfoURL = tsUser.URL + "/userinfo"

			// Test authorization
			authorized, userID, _, err := provider.Authorization(context.Background(), &oauth2.Token{AccessToken: "test"})
			require.NoError(t, err)
			require.Equal(t, tc.email, userID)
			require.Equal(t, tc.expected, authorized, "Expected %v for email %s", tc.expected, tc.email)
		})
	}
}

func TestOIDCProviderAttributeMatching(t *testing.T) {
	// Setup test server with OIDC configuration
	configServer := gin.New()
	configServer.GET("/.well-known/openid_configuration", func(c *gin.Context) {
		c.JSON(200, map[string]interface{}{
			"authorization_endpoint": "http://localhost/auth",
			"token_endpoint":         "http://localhost/token",
			"userinfo_endpoint":      "http://localhost/userinfo",
		})
	})
	tsConfig := httptest.NewServer(configServer)
	defer tsConfig.Close()

	testCases := []struct {
		name                  string
		allowedAttributes     map[string][]string
		allowedAttributesGlob map[string][]string
		userInfo              map[string]interface{}
		expected              bool
	}{
		{
			name:              "allow all when no restrictions",
			allowedAttributes: nil,
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com"},
			expected:          true,
		},
		{
			name:              "exact match on string attribute",
			allowedAttributes: map[string][]string{"/department": {"engineering"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "department": "engineering"},
			expected:          true,
		},
		{
			name:              "no match on string attribute",
			allowedAttributes: map[string][]string{"/department": {"engineering"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "department": "marketing"},
			expected:          false,
		},
		{
			name:              "match on array attribute",
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "groups": []interface{}{"users", "admin"}},
			expected:          true,
		},
		{
			name:              "no match on array attribute",
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "groups": []interface{}{"users", "developers"}},
			expected:          false,
		},
		{
			name:              "multiple allowed values - match",
			allowedAttributes: map[string][]string{"/role": {"admin", "moderator"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "role": "moderator"},
			expected:          true,
		},
		{
			name:              "nested attribute match",
			allowedAttributes: map[string][]string{"/org/team": {"platform"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com", "org": map[string]interface{}{"team": "platform"}},
			expected:          true,
		},
		{
			name:                  "glob pattern match on string",
			allowedAttributesGlob: map[string][]string{"/department": {"eng*"}},
			userInfo:              map[string]interface{}{"sub": "user1", "email": "user@example.com", "department": "engineering"},
			expected:              true,
		},
		{
			name:                  "glob pattern no match on string",
			allowedAttributesGlob: map[string][]string{"/department": {"eng*"}},
			userInfo:              map[string]interface{}{"sub": "user1", "email": "user@example.com", "department": "marketing"},
			expected:              false,
		},
		{
			name:                  "glob pattern match on array",
			allowedAttributesGlob: map[string][]string{"/groups": {"*-admins"}},
			userInfo:              map[string]interface{}{"sub": "user1", "email": "user@example.com", "groups": []interface{}{"users", "platform-admins"}},
			expected:              true,
		},
		{
			name:                  "glob pattern no match on array",
			allowedAttributesGlob: map[string][]string{"/groups": {"*-admins"}},
			userInfo:              map[string]interface{}{"sub": "user1", "email": "user@example.com", "groups": []interface{}{"users", "developers"}},
			expected:              false,
		},
		{
			name:              "missing attribute - no match",
			allowedAttributes: map[string][]string{"/department": {"engineering"}},
			userInfo:          map[string]interface{}{"sub": "user1", "email": "user@example.com"},
			expected:          false,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Create provider with attribute restrictions
			p, err := NewOIDCProvider(
				tsConfig.URL+"/.well-known/openid_configuration",
				[]string{"openid", "profile"},
				"/sub",
				"TestOIDC",
				TestOIDCExternalURL,
				TestOIDCClientID,
				TestOIDCClientSecret,
				[]string{}, // no user restrictions
				[]string{}, // no user glob restrictions
				tc.allowedAttributes,
				tc.allowedAttributesGlob,
				"",
				false,
				[]byte("test-secret"),
			)
			require.NoError(t, err)

			// Mock userinfo endpoint
			userServer := gin.New()
			userServer.GET("/userinfo", func(c *gin.Context) {
				c.JSON(200, tc.userInfo)
			})
			tsUser := httptest.NewServer(userServer)
			defer tsUser.Close()

			// Update provider's userinfo URL for this test
			provider := p.(*oidcProvider)
			provider.userInfoURL = tsUser.URL + "/userinfo"

			// Test authorization
			authorized, _, _, err := provider.Authorization(context.Background(), &oauth2.Token{AccessToken: "test"})
			require.NoError(t, err)
			require.Equal(t, tc.expected, authorized, "Expected %v for test case %s", tc.expected, tc.name)
		})
	}
}

func TestOIDCPKCEVerifier(t *testing.T) {
	p, _, _, ts := setupOIDCTest(nil, "")
	defer ts.Close()
	op := p.(*oidcProvider)

	v := op.pkceVerifier("state-a")
	require.Regexp(t, `^[A-Za-z0-9_-]{43}$`, v) // RFC 7636 unreserved, minimum length
	require.Equal(t, v, op.pkceVerifier("state-a"), "any replica must derive the same verifier")
	require.NotEqual(t, v, op.pkceVerifier("state-b"))

	// A login started on one replica must be completable on another: the
	// verifier B derives must match the challenge A sent to the IdP.
	pa, _, _, tsa := setupOIDCTest(nil, "")
	defer tsa.Close()
	authURL, err := pa.AuthCodeURL("state-a")
	require.NoError(t, err)
	u, err := url.Parse(authURL)
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(op.pkceVerifier("state-a")))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(sum[:]), u.Query().Get("code_challenge"))

	other := *op
	other.pkceSecret = []byte("another-secret")
	require.NotEqual(t, v, other.pkceVerifier("state-a"), "verifier must depend on the secret")

	_, err = NewOIDCProvider(ts.URL+"/.well-known/openid_configuration", nil, "/sub", "x", TestOIDCExternalURL, "id", "secret", nil, nil, nil, nil, "", false, nil)
	require.Error(t, err, "empty PKCE secret must be rejected")
}

func TestOIDCEmailVerified(t *testing.T) {
	tc := []struct {
		name      string
		configure func(*oidcProvider)
		userResp  string
		expect    bool
	}{
		{
			name:      "verified email matches user glob",
			configure: func(p *oidcProvider) { p.allowedUsersGlob = []glob.Glob{glob.MustCompile("*@example.com")} },
			userResp:  `{"sub":"1","email":"user@example.com","email_verified":true}`,
			expect:    true,
		},
		{
			name:      "unverified email does not match user glob",
			configure: func(p *oidcProvider) { p.allowedUsersGlob = []glob.Glob{glob.MustCompile("*@example.com")} },
			userResp:  `{"sub":"1","email":"user@example.com","email_verified":false}`,
			expect:    false,
		},
		{
			name:      "missing claim does not match exact user",
			configure: func(p *oidcProvider) { p.allowedUsers = []string{"user@example.com"} },
			userResp:  `{"sub":"1","email":"user@example.com"}`,
			expect:    false,
		},
		{
			name:      "string claim",
			configure: func(p *oidcProvider) { p.allowedUsers = []string{"user@example.com"} },
			userResp:  `{"sub":"1","email":"user@example.com","email_verified":"true"}`,
			expect:    true,
		},
		{
			name: "opt out",
			configure: func(p *oidcProvider) {
				p.allowedUsers = []string{"user@example.com"}
				p.allowUnverifiedEmail = true
			},
			userResp: `{"sub":"1","email":"user@example.com"}`,
			expect:   true,
		},
		{
			name: "unverified email does not match attribute glob",
			configure: func(p *oidcProvider) {
				p.allowedAttributesGlob = map[string][]glob.Glob{"/email": {glob.MustCompile("*@example.com")}}
			},
			userResp: `{"sub":"1","email":"user@example.com","email_verified":false}`,
			expect:   false,
		},
		{
			name: "other attributes still match",
			configure: func(p *oidcProvider) {
				p.allowedUsersGlob = []glob.Glob{glob.MustCompile("*@example.com")}
				p.allowedAttributes = map[string][]string{"/groups": {"admin"}}
			},
			userResp: `{"sub":"1","email":"user@example.com","email_verified":false,"groups":["admin"]}`,
			expect:   true,
		},
		{
			name:      "no restrictions",
			configure: func(p *oidcProvider) {},
			userResp:  `{"sub":"1","email":"user@example.com","email_verified":false}`,
			expect:    true,
		},
		{
			name: "user id is not email",
			configure: func(p *oidcProvider) {
				p.userIDField = "/sub"
				p.allowedUsers = []string{"1"}
			},
			userResp: `{"sub":"1","email":"user@example.com","email_verified":false}`,
			expect:   true,
		},
	}
	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			p, _, userinfo, tsConfig := setupOIDCTest(nil, "/email")
			defer tsConfig.Close()
			tt.configure(p.(*oidcProvider))
			userinfo.GET("/userinfo", func(c *gin.Context) {
				c.Data(http.StatusOK, "application/json", []byte(tt.userResp))
			})
			ok, _, _, err := p.Authorization(context.Background(), &oauth2.Token{AccessToken: "test"})
			require.NoError(t, err)
			require.Equal(t, tt.expect, ok)
		})
	}
}

func makeTestIDToken(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString([]byte("idp-signing-key"))
	require.NoError(t, err)
	return signed
}

func TestOIDCGroupsFromIDToken(t *testing.T) {
	tc := []struct {
		name              string
		userResp          string
		idToken           string
		allowedAttributes map[string][]string
		allowedAttrGlobs  map[string][]glob.Glob
		expectAuthorized  bool
		expectHasGroups   bool
		expectGroups      any
	}{
		{
			name:              "groups fetched from id_token when missing from userinfo",
			userResp:          `{"sub":"user1"}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"users", "admin"}}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  true,
			expectHasGroups:   true,
			expectGroups:      []any{"users", "admin"},
		},
		{
			name:             "groups from id_token match attribute glob",
			userResp:         `{"sub":"user1"}`,
			idToken:          makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"users", "platform-admins"}}),
			allowedAttrGlobs: map[string][]glob.Glob{"/groups": {glob.MustCompile("*-admins")}},
			expectAuthorized: true,
			expectHasGroups:  true,
			expectGroups:     []any{"users", "platform-admins"},
		},
		{
			name:              "groups from id_token denied when not matching",
			userResp:          `{"sub":"user1"}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"users"}}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   true,
			expectGroups:      []any{"users"},
		},
		{
			name:              "userinfo groups take precedence over id_token",
			userResp:          `{"sub":"user1","groups":["users"]}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"admin"}}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   true,
			expectGroups:      []any{"users"},
		},
		{
			name:              "empty userinfo groups slice takes precedence over id_token",
			userResp:          `{"sub":"user1","groups":[]}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"admin"}}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   true,
			expectGroups:      []any{},
		},
		{
			name:              "null userinfo groups falls back to id_token",
			userResp:          `{"sub":"user1","groups":null}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"admin"}}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  true,
			expectHasGroups:   true,
			expectGroups:      []any{"admin"},
		},
		{
			name:             "groups populated in userInfo even with no restrictions",
			userResp:         `{"sub":"user1"}`,
			idToken:          makeTestIDToken(t, jwt.MapClaims{"sub": "user1", "groups": []string{"dev"}}),
			expectAuthorized: true,
			expectHasGroups:  true,
			expectGroups:     []any{"dev"},
		},
		{
			name:              "id_token without groups leaves groups absent",
			userResp:          `{"sub":"user1"}`,
			idToken:           makeTestIDToken(t, jwt.MapClaims{"sub": "user1"}),
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   false,
		},
		{
			name:              "malformed id_token ignored and fails closed",
			userResp:          `{"sub":"user1"}`,
			idToken:           "not-a-valid-jwt",
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   false,
		},
		{
			name:              "missing id_token leaves groups absent",
			userResp:          `{"sub":"user1"}`,
			allowedAttributes: map[string][]string{"/groups": {"admin"}},
			expectAuthorized:  false,
			expectHasGroups:   false,
		},
	}

	for _, tt := range tc {
		t.Run(tt.name, func(t *testing.T) {
			p, _, userinfo, tsConfig := setupOIDCTest(nil, "/sub")
			defer tsConfig.Close()

			op := p.(*oidcProvider)
			op.allowedAttributes = tt.allowedAttributes
			op.allowedAttributesGlob = tt.allowedAttrGlobs

			userinfo.GET("/userinfo", func(c *gin.Context) {
				c.Data(http.StatusOK, "application/json", []byte(tt.userResp))
			})

			tok := &oauth2.Token{AccessToken: "test-access-token"}
			if tt.idToken != "" {
				tok = tok.WithExtra(map[string]any{"id_token": tt.idToken})
			}

			ok, userID, userInfo, err := p.Authorization(context.Background(), tok)
			require.NoError(t, err)
			require.Equal(t, "user1", userID)
			require.Equal(t, tt.expectAuthorized, ok)

			groups, exists := userInfo["groups"]
			require.Equal(t, tt.expectHasGroups, exists)
			if tt.expectHasGroups {
				require.Equal(t, tt.expectGroups, groups)
			}
		})
	}
}
