package auth

import (
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"

	"github.com/gin-contrib/sessions"
	"github.com/gin-gonic/gin"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/utils"
	"go.uber.org/zap"
	"golang.org/x/crypto/bcrypt"
)

// publicAuthErrorMessage is the generic message rendered to callers;
// internal error details are logged server-side and never returned.
const publicAuthErrorMessage = "Authentication failed"

//go:embed templates/*
var templateFS embed.FS

type AuthRouter struct {
	logger               *zap.Logger
	passwordHash         []string
	providers            []Provider
	loginTemplate        *template.Template
	unauthorizedTemplate *template.Template
	errorTemplate        *template.Template
	// When true, do not auto-redirect to the sole provider even if
	// there is only one provider and no password is set.
	noProviderAutoSelect bool
	// userInfoFields is a list of top-level keys to retain from the
	// provider's userinfo response. When non-empty, all other keys are
	// stripped before the data is stored in the session cookie. This
	// prevents oversized cookies when the provider returns many claims.
	userInfoFields []string
	flows          *FlowCookies
}

func NewAuthRouter(logger *zap.Logger, passwordHash []string, noProviderAutoSelect bool, userInfoFields []string, flows *FlowCookies, providers ...Provider) (*AuthRouter, error) {
	tmpl, err := template.ParseFS(templateFS, "templates/login.html")
	if err != nil {
		return nil, err
	}

	unauthorizedTmpl, err := template.ParseFS(templateFS, "templates/unauthorized.html")
	if err != nil {
		return nil, err
	}

	errorTmpl, err := template.ParseFS(templateFS, "templates/error.html")
	if err != nil {
		return nil, err
	}

	if logger == nil {
		logger = zap.NewNop()
	}

	return &AuthRouter{
		logger:               logger,
		passwordHash:         passwordHash,
		providers:            providers,
		loginTemplate:        tmpl,
		unauthorizedTemplate: unauthorizedTmpl,
		errorTemplate:        errorTmpl,
		noProviderAutoSelect: noProviderAutoSelect,
		userInfoFields:       userInfoFields,
		flows:                flows,
	}, nil
}

// Flows returns the per-flow cookie store, which the IdP router shares.
func (a *AuthRouter) Flows() *FlowCookies {
	return a.flows
}

const (
	LoginEndpoint          = "/.auth/login"
	LogoutEndpoint         = "/.auth/logout"
	GoogleAuthEndpoint     = "/.auth/google"
	GoogleCallbackEndpoint = "/.auth/google/callback"
	GitHubAuthEndpoint     = "/.auth/github"
	GitHubCallbackEndpoint = "/.auth/github/callback"
	OIDCAuthEndpoint       = "/.auth/oidc"
	OIDCCallbackEndpoint   = "/.auth/oidc/callback"

	PasswordProvider = "password"
	PasswordUserID   = "password_user"

	SessionKeyAuthorized = "authorized"
	SessionKeyUserID     = "user_id"
	SessionKeyUserInfo   = "user_info"
)

func (a *AuthRouter) SetupRoutes(router gin.IRouter) {
	router.GET(LoginEndpoint, a.handleLogin)
	router.POST(LoginEndpoint, a.handleLoginPost)
	router.GET(LogoutEndpoint, a.handleLogout)
	for _, provider := range a.providers {
		router.GET(provider.RedirectURL(), func(c *gin.Context) {
			state := c.Query("state")
			redirectURL, ok := a.flows.Get(c, oauthFlowPrefix, state)
			if !ok {
				a.renderError(c, http.StatusBadRequest, publicAuthErrorMessage, errors.New("OAuth state is missing or expired"))
				return
			}
			a.flows.Delete(c, oauthFlowPrefix, state)
			if oauthErr := c.Query("error"); oauthErr != "" {
				desc := c.Query("error_description")
				a.renderError(c, http.StatusBadRequest, publicAuthErrorMessage, fmt.Errorf("OAuth provider error %q: %s", oauthErr, desc))
				return
			}
			token, err := provider.Exchange(c, state)
			if err != nil {
				a.renderError(c, http.StatusBadRequest, publicAuthErrorMessage, err)
				return
			}
			ok, user, userInfo, err := provider.Authorization(c, token)
			if err != nil {
				a.renderError(c, http.StatusBadGateway, publicAuthErrorMessage, err)
				return
			}
			if !ok {
				a.renderUnauthorized(c, user, provider.Name())
				return
			}
			session := sessions.Default(c)
			session.Set(SessionKeyAuthorized, true)
			session.Set(SessionKeyUserID, user)
			if userInfo != nil {
				if len(a.userInfoFields) > 0 {
					userInfo = filterUserInfo(userInfo, a.userInfoFields)
				}
				if userInfoJSON, err := json.Marshal(userInfo); err == nil {
					session.Set(SessionKeyUserInfo, string(userInfoJSON))
				}
			}
			if err := session.Save(); err != nil {
				a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
				return
			}

			if redirectURL == "" {
				redirectURL = "/"
			}
			c.Redirect(http.StatusFound, redirectURL)
		})

		router.GET(provider.AuthURL(), func(c *gin.Context) {
			state, err := utils.GenerateState()
			if err != nil {
				a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
				return
			}
			url, err := provider.AuthCodeURL(state)
			if err != nil {
				a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
				return
			}
			if err := a.flows.Set(c, oauthFlowPrefix, state, safeRedirect(c.Query("rd"))); err != nil {
				a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
				return
			}
			c.Redirect(http.StatusFound, url)
		})
	}
}

func (a *AuthRouter) handleLogin(c *gin.Context) {
	if c.Request.Method == "POST" {
		a.handleLoginPost(c)
		return
	}
	// Auto-redirect to the sole provider if enabled and no password is set
	if !a.noProviderAutoSelect && len(a.passwordHash) == 0 && len(a.providers) == 1 {
		c.Redirect(http.StatusFound, withRedirect(a.providers[0].AuthURL(), safeRedirect(c.Query("rd"))))
		return
	}
	a.renderLogin(c, "")
}

func (a *AuthRouter) handleLoginPost(c *gin.Context) {
	password := c.PostForm("password")
	var errorMessage string

	if password == "" {
		errorMessage = "Password is required"
	} else {
		var isValid bool
		for _, hash := range a.passwordHash {
			err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password))
			if err == nil {
				isValid = true
				break
			}
		}

		if !isValid {
			errorMessage = "Invalid password"
		}
	}

	if errorMessage != "" {
		a.renderLogin(c, errorMessage)
		return
	}

	session := sessions.Default(c)
	session.Set(SessionKeyAuthorized, true)
	session.Set(SessionKeyUserID, PasswordUserID)
	if err := session.Save(); err != nil {
		a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
		return
	}

	redirectURL := safeRedirect(c.PostForm("rd"))
	if redirectURL == "" {
		redirectURL = "/"
	}
	c.Redirect(http.StatusFound, redirectURL)
}

func (a *AuthRouter) handleLogout(c *gin.Context) {
	session := sessions.Default(c)
	session.Delete(SessionKeyAuthorized)
	if err := session.Save(); err != nil {
		a.renderError(c, http.StatusInternalServerError, publicAuthErrorMessage, err)
		return
	}
	c.Redirect(http.StatusFound, LoginEndpoint)
}

func (a *AuthRouter) RequireAuth() gin.HandlerFunc {
	return func(c *gin.Context) {
		session := sessions.Default(c)
		authorized := session.Get(SessionKeyAuthorized)
		if authorized == nil {
			// The return address travels with the flow rather than in the
			// session, so concurrent flows cannot overwrite each other's.
			c.Redirect(http.StatusFound, withRedirect(LoginEndpoint, safeRedirect(c.Request.URL.RequestURI())))
			c.Abort()
			return
		}

		if !authorized.(bool) {
			// not expected
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "Unauthorized"})
			return
		}
		c.Next()
	}
}

type loginTemplateData struct {
	Providers     []Provider
	HasPassword   bool
	PasswordError string
	Redirect      string
}

type unauthorizedTemplateData struct {
	UserID   string
	Provider string
}

type errorTemplateData struct {
	ErrorMessage string
}

func (a *AuthRouter) renderLogin(c *gin.Context, passwordError string) {
	data := loginTemplateData{
		Providers:     a.providers,
		HasPassword:   len(a.passwordHash) > 0,
		PasswordError: passwordError,
		Redirect:      safeRedirect(c.Request.FormValue("rd")),
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	if passwordError != "" {
		c.Status(http.StatusBadRequest)
	} else {
		c.Status(http.StatusOK)
	}
	if err := a.loginTemplate.Execute(c.Writer, data); err != nil {
		c.AbortWithError(http.StatusInternalServerError, err)
		return
	}
}

func (a *AuthRouter) renderUnauthorized(c *gin.Context, userID, providerName string) {
	data := unauthorizedTemplateData{
		UserID:   userID,
		Provider: providerName,
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Status(http.StatusForbidden)
	if err := a.unauthorizedTemplate.Execute(c.Writer, data); err != nil {
		c.AbortWithError(http.StatusInternalServerError, err)
		return
	}
}

// filterUserInfo returns a copy of m containing only the listed keys.
func filterUserInfo(m map[string]any, keys []string) map[string]any {
	filtered := make(map[string]any, len(keys))
	for _, k := range keys {
		if v, ok := m[k]; ok {
			filtered[k] = v
		}
	}
	return filtered
}

// renderError writes a generic error page with publicMsg and logs the
// internal err server-side; err is never sent to the caller.
func (a *AuthRouter) renderError(c *gin.Context, status int, publicMsg string, err error) {
	if status == 0 {
		status = http.StatusInternalServerError
	}
	if a.logger != nil && err != nil {
		a.logger.Warn("auth error",
			zap.Int("status", status),
			zap.String("path", c.Request.URL.Path),
			zap.String("public_message", publicMsg),
			zap.Error(err),
		)
	}
	data := errorTemplateData{
		ErrorMessage: publicMsg,
	}
	c.Header("Content-Type", "text/html; charset=utf-8")
	c.Status(status)
	if templateErr := a.errorTemplate.Execute(c.Writer, data); templateErr != nil {
		c.AbortWithError(http.StatusInternalServerError, templateErr)
		return
	}
	c.Abort()
}
