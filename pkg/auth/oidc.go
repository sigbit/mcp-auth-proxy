package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/gin-gonic/gin"
	"github.com/gobwas/glob"
	"github.com/golang-jwt/jwt/v5"
	"github.com/mattn/go-jsonpointer"
	"golang.org/x/oauth2"
)

type oidcProvider struct {
	oauth2                oauth2.Config
	providerName          string
	userInfoURL           string
	userIDField           string
	allowedUsers          []string
	allowedUsersGlob      []glob.Glob
	allowedAttributes     map[string][]string
	allowedAttributesGlob map[string][]glob.Glob
	// promptValue, if non-empty, is sent as the OIDC `prompt` query parameter
	// on the authorization request. Common values: "login" (force the IdP to
	// show a login screen even when a valid SSO session exists), "consent",
	// "select_account", "none". Useful for IdPs (e.g. Entra ID) where silent
	// SSO would otherwise hide whether MFA was challenged.
	promptValue          string
	allowUnverifiedEmail bool
	// pkceSecret keys the per-flow PKCE code_verifier derivation. It must be
	// the proxy's own secret (shared by replicas), never one the IdP knows.
	pkceSecret []byte
}

func NewOIDCProvider(
	configurationURL string, scopes []string, userIDField string,
	providerName, externalURL, clientID, clientSecret string, allowedUsers []string, allowedUsersGlob []string,
	allowedAttributes map[string][]string, allowedAttributesGlob map[string][]string,
	promptValue string, allowUnverifiedEmail bool, pkceSecret []byte,
) (Provider, error) {
	if len(pkceSecret) == 0 {
		return nil, errors.New("OIDC PKCE secret must not be empty")
	}
	resp, err := http.Get(configurationURL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("OIDC configuration request failed: %s", resp.Status)
	}
	var cfg struct {
		AuthEndpoint  string `json:"authorization_endpoint"`
		TokenEndpoint string `json:"token_endpoint"`
		UserInfo      string `json:"userinfo_endpoint"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&cfg); err != nil {
		return nil, err
	}
	r, err := url.JoinPath(externalURL, OIDCCallbackEndpoint)
	if err != nil {
		return nil, err
	}

	// Compile glob patterns
	var compiledGlobs []glob.Glob
	for _, pattern := range allowedUsersGlob {
		if pattern != "" {
			g, err := glob.Compile(pattern)
			if err != nil {
				return nil, err
			}
			compiledGlobs = append(compiledGlobs, g)
		}
	}

	// Compile attribute glob patterns
	compiledAttributeGlobs := make(map[string][]glob.Glob)
	for key, patterns := range allowedAttributesGlob {
		for _, pattern := range patterns {
			if pattern != "" {
				g, err := glob.Compile(pattern)
				if err != nil {
					return nil, err
				}
				compiledAttributeGlobs[key] = append(compiledAttributeGlobs[key], g)
			}
		}
	}

	return &oidcProvider{
		oauth2: oauth2.Config{
			ClientID:     clientID,
			ClientSecret: clientSecret,
			RedirectURL:  r,
			Scopes:       scopes,
			Endpoint: oauth2.Endpoint{
				AuthURL:  cfg.AuthEndpoint,
				TokenURL: cfg.TokenEndpoint,
			},
		},
		providerName:          providerName,
		userInfoURL:           cfg.UserInfo,
		userIDField:           userIDField,
		allowedUsers:          allowedUsers,
		allowedUsersGlob:      compiledGlobs,
		allowedAttributes:     allowedAttributes,
		allowedAttributesGlob: compiledAttributeGlobs,
		promptValue:           promptValue,
		allowUnverifiedEmail:  allowUnverifiedEmail,
		pkceSecret:            pkceSecret,
	}, nil
}

func (p *oidcProvider) Name() string {
	return p.providerName
}

func (p *oidcProvider) Type() string {
	return "oidc"
}

func (p *oidcProvider) RedirectURL() string {
	return OIDCCallbackEndpoint
}

func (p *oidcProvider) AuthURL() string {
	return OIDCAuthEndpoint
}

// pkceVerifier derives a flow's RFC 7636 code_verifier (43 chars) as
// HMAC-SHA256(secret, state). The state is random per flow and the secret never
// leaves the proxy, so the verifier is unpredictable to anyone who sees the
// redirect, while any replica can recompute it and a restart loses nothing.
func (p *oidcProvider) pkceVerifier(state string) string {
	m := hmac.New(sha256.New, p.pkceSecret)
	m.Write([]byte("oidc-pkce-verifier:" + state))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (p *oidcProvider) AuthCodeURL(state string) (string, error) {
	opts := []oauth2.AuthCodeOption{oauth2.S256ChallengeOption(p.pkceVerifier(state))}
	if p.promptValue != "" {
		opts = append(opts, oauth2.SetAuthURLParam("prompt", p.promptValue))
	}
	authURL := p.oauth2.AuthCodeURL(state, opts...)
	return authURL, nil
}

func (p *oidcProvider) Exchange(c *gin.Context, state string) (*oauth2.Token, error) {
	if c.Query("state") != state {
		return nil, errors.New("invalid OAuth state")
	}
	code := c.Query("code")
	token, err := p.oauth2.Exchange(c, code, oauth2.VerifierOption(p.pkceVerifier(state)))
	if err != nil {
		return nil, err
	}
	return token, nil
}

func (p *oidcProvider) Authorization(ctx context.Context, token *oauth2.Token) (bool, string, map[string]any, error) {
	client := p.oauth2.Client(ctx, token)
	resp, err := client.Get(p.userInfoURL)
	if err != nil {
		return false, "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return false, "", nil, fmt.Errorf("userinfo request failed: %s", resp.Status)
	}
	var obj any
	if err := json.NewDecoder(resp.Body).Decode(&obj); err != nil {
		return false, "", nil, err
	}
	userInfoMap, ok := obj.(map[string]any)
	if !ok {
		return false, "", nil, errors.New("userinfo response is not a JSON object")
	}
	if userInfoMap["groups"] == nil {
		if groups, ok := groupsFromIDToken(token); ok {
			userInfoMap["groups"] = groups
		}
	}
	v, err := jsonpointer.Get(obj, p.userIDField)
	if err != nil {
		return false, "", nil, err
	}
	userID, ok := v.(string)
	if !ok {
		return false, "", nil, errors.New("user ID field is not a string")
	}

	// If no restrictions are set, allow all users
	if len(p.allowedUsers) == 0 && len(p.allowedUsersGlob) == 0 && len(p.allowedAttributes) == 0 && len(p.allowedAttributesGlob) == 0 {
		return true, userID, userInfoMap, nil
	}

	emailUsable := p.allowUnverifiedEmail || emailVerified(userInfoMap)

	if p.userIDField != "/email" || emailUsable {
		if slices.Contains(p.allowedUsers, userID) {
			return true, userID, userInfoMap, nil
		}
		for _, g := range p.allowedUsersGlob {
			if g.Match(userID) {
				return true, userID, userInfoMap, nil
			}
		}
	}

	// Check exact attribute matches
	for key, allowedValues := range p.allowedAttributes {
		if key == "/email" && !emailUsable {
			continue
		}
		attrValue, err := jsonpointer.Get(obj, key)
		if err != nil {
			continue // Attribute not found, skip
		}
		if matchAttributeValue(attrValue, allowedValues) {
			return true, userID, userInfoMap, nil
		}
	}

	// Check attribute glob patterns
	for key, globs := range p.allowedAttributesGlob {
		if key == "/email" && !emailUsable {
			continue
		}
		attrValue, err := jsonpointer.Get(obj, key)
		if err != nil {
			continue // Attribute not found, skip
		}
		if matchAttributeGlob(attrValue, globs) {
			return true, userID, userInfoMap, nil
		}
	}

	return false, userID, userInfoMap, nil
}

// matchAttributeValue checks if an attribute value matches any of the allowed values.
// Supports string values and arrays of strings.
func matchAttributeValue(attrValue any, allowedValues []string) bool {
	switch v := attrValue.(type) {
	case string:
		return slices.Contains(allowedValues, v)
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				if slices.Contains(allowedValues, s) {
					return true
				}
			}
		}
	}
	return false
}

// matchAttributeGlob checks if an attribute value matches any of the glob patterns.
// Supports string values and arrays of strings.
func matchAttributeGlob(attrValue any, globs []glob.Glob) bool {
	switch v := attrValue.(type) {
	case string:
		for _, g := range globs {
			if g.Match(v) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok {
				for _, g := range globs {
					if g.Match(s) {
						return true
					}
				}
			}
		}
	}
	return false
}

func emailVerified(userInfo map[string]any) bool {
	switch v := userInfo["email_verified"].(type) {
	case bool:
		return v
	case string:
		return v == "true"
	}
	return false
}

// groupsFromIDToken extracts the "groups" claim from the OAuth2 token's
// id_token JWT. Signature verification is intentionally skipped because the
// id_token was retrieved directly from the IdP's token endpoint over TLS.
func groupsFromIDToken(token *oauth2.Token) (any, bool) {
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		return nil, false
	}
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(rawIDToken, claims); err != nil {
		return nil, false
	}
	groups, ok := claims["groups"]
	if !ok || groups == nil {
		return nil, false
	}
	return groups, true
}
