package idp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"mime/multipart"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func noRedirectClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

func requireInvalidRequest(t *testing.T, resp *http.Response, description string) {
	t.Helper()
	require.Equal(t, http.StatusBadRequest, resp.StatusCode)
	require.Empty(t, resp.Header.Get("Location"))
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	require.Equal(t, "invalid_request", body["error"])
	require.Contains(t, body["error_description"], description)
}

func TestAuthorizeRejectsDuplicateParameters(t *testing.T) {
	server, _, _ := setupTestServer(t)
	regResp := registerTestClient(t, server.URL)
	base := fmt.Sprintf("%s%s?response_type=code&client_id=%s&redirect_uri=%s&state=test-state",
		server.URL, AuthorizationEndpoint, regResp.ClientID,
		url.QueryEscape("http://localhost:8080/callback"))

	for _, tc := range []struct {
		name  string
		extra string
	}{
		{"client_id", "&client_id=other-client"},
		{"redirect_uri", "&redirect_uri=" + url.QueryEscape("https://example.com/callback")},
		{"response_type", "&response_type=token"},
		{"state", "&state=other-state"},
		{"scope", "&scope=test&scope=other"},
		{"code_challenge", "&code_challenge=aaa&code_challenge=bbb"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := noRedirectClient().Get(base + tc.extra)
			require.NoError(t, err)
			defer resp.Body.Close()
			requireInvalidRequest(t, resp, tc.name)
		})
	}
}

func TestAuthorizeAllowsRepeatedResourceAudienceAndUnknownParameters(t *testing.T) {
	server, _, _ := setupTestServer(t)
	regResp := registerTestClient(t, server.URL)

	authURL := fmt.Sprintf("%s%s?response_type=code&client_id=%s&redirect_uri=%s&state=test-state&resource=%s&resource=%s&audience=%s&audience=%s&custom=1&custom=2",
		server.URL, AuthorizationEndpoint, regResp.ClientID,
		url.QueryEscape("http://localhost:8080/callback"),
		url.QueryEscape("http://localhost:8080"), url.QueryEscape("http://localhost:8080/mcp"),
		url.QueryEscape("http://localhost:8080"), url.QueryEscape("http://localhost:8080"))

	resp, err := noRedirectClient().Get(authURL)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Contains(t, []int{http.StatusFound, http.StatusSeeOther}, resp.StatusCode)
	require.Contains(t, resp.Header.Get("Location"), strings.ReplaceAll(AuthorizationReturnEndpoint, ":ar_id", ""))
}

func TestTokenRejectsDuplicateParameters(t *testing.T) {
	server, _, _ := setupTestServer(t)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"grant_type", "grant_type=refresh_token&grant_type=authorization_code&refresh_token=x"},
		{"client_id", "grant_type=refresh_token&refresh_token=x&client_id=a&client_id=b"},
		{"refresh_token", "grant_type=refresh_token&refresh_token=x&refresh_token=y"},
		{"code_verifier", "grant_type=authorization_code&code=x&code_verifier=a&code_verifier=b"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Post(server.URL+TokenEndpoint, "application/x-www-form-urlencoded", strings.NewReader(tc.body))
			require.NoError(t, err)
			defer resp.Body.Close()
			requireInvalidRequest(t, resp, tc.name)
		})
	}
}

func TestTokenRejectsClientAssertion(t *testing.T) {
	server, _, _ := setupTestServer(t)

	for _, tc := range []struct {
		name string
		body string
	}{
		{"client_assertion", "grant_type=refresh_token&refresh_token=x&client_assertion=not-a-jwt"},
		{"client_assertion_type", "grant_type=refresh_token&refresh_token=x&client_assertion_type=" + url.QueryEscape("urn:ietf:params:oauth:client-assertion-type:jwt-bearer")},
		{"empty client_assertion", "grant_type=refresh_token&refresh_token=x&client_assertion="},
	} {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := http.Post(server.URL+TokenEndpoint, "application/x-www-form-urlencoded", strings.NewReader(tc.body))
			require.NoError(t, err)
			defer resp.Body.Close()
			requireInvalidRequest(t, resp, "client_assertion")
		})
	}

	t.Run("multipart", func(t *testing.T) {
		var body bytes.Buffer
		writer := multipart.NewWriter(&body)
		require.NoError(t, writer.WriteField("grant_type", "refresh_token"))
		require.NoError(t, writer.WriteField("refresh_token", "x"))
		require.NoError(t, writer.WriteField("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"))
		require.NoError(t, writer.WriteField("client_assertion", "not-a-jwt"))
		require.NoError(t, writer.Close())

		resp, err := http.Post(server.URL+TokenEndpoint, writer.FormDataContentType(), &body)
		require.NoError(t, err)
		defer resp.Body.Close()
		requireInvalidRequest(t, resp, "client_assertion")
	})
}
