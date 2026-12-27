package main

import (
	"fmt"
	"os"
	"strings"
	"time"

	mcpproxy "github.com/sigbit/mcp-auth-proxy/v2/pkg/mcp-proxy"
	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
	"github.com/spf13/cobra"
)

func getEnvWithDefault(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvBoolWithDefault(key string, defaultValue bool) bool {
	if value := os.Getenv(key); value != "" {
		return strings.EqualFold(value, "true") || value == "1"
	}
	return defaultValue
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

// splitWithEscapes splits a string by delimiter, respecting escape sequences
// e.g., "a,b\,c,d" with delimiter "," returns ["a", "b,c", "d"]
func splitWithEscapes(s, delimiter string) []string {
	if s == "" {
		return []string{}
	}

	var result []string
	var current strings.Builder
	escaped := false

	for i := 0; i < len(s); i++ {
		if escaped {
			current.WriteByte(s[i])
			escaped = false
		} else if s[i] == '\\' && i+1 < len(s) {
			// Check if next character is the delimiter
			if strings.HasPrefix(s[i+1:], delimiter) {
				// Skip the backslash and add the delimiter character
				escaped = true
			} else {
				// Not escaping delimiter, keep the backslash
				current.WriteByte(s[i])
			}
		} else if strings.HasPrefix(s[i:], delimiter) {
			// Found unescaped delimiter
			result = append(result, strings.TrimSpace(current.String()))
			current.Reset()
			i += len(delimiter) - 1 // -1 because loop will increment
		} else {
			current.WriteByte(s[i])
		}
	}

	// Add the last part
	result = append(result, strings.TrimSpace(current.String()))
	return result
}

// parseAttributeMap parses a comma-separated string of key=value pairs into a map
// where each key can have multiple values. Format: /key1=value1,/key1=value2,/key2=value3
// Keys are JSON pointers to attributes in the userinfo response.
func parseAttributeMap(s string) map[string][]string {
	result := make(map[string][]string)
	if s == "" {
		return result
	}
	parts := splitWithEscapes(s, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		eqIdx := strings.Index(part, "=")
		if eqIdx == -1 {
			continue
		}
		key := strings.TrimSpace(part[:eqIdx])
		value := strings.TrimSpace(part[eqIdx+1:])
		if key != "" && value != "" {
			result[key] = append(result[key], value)
		}
	}
	return result
}

func parseHeaderMapping(s string) map[string]string {
	result := make(map[string]string)
	if s == "" {
		return result
	}
	parts := splitWithEscapes(s, ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		colonIdx := strings.LastIndex(part, ":")
		if colonIdx == -1 {
			continue
		}
		pointer := strings.TrimSpace(part[:colonIdx])
		header := strings.TrimSpace(part[colonIdx+1:])
		if pointer != "" && header != "" {
			result[pointer] = header
		}
	}
	return result
}

type proxyRunnerFunc func(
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
	oidcAllowUnverifiedEmail bool,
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
	consentTitle string,
	consentDescription string,
	logClientIP bool,
	jwtBearerAllowedSubjects map[string][]string,
) error

func main() {
	if err := newRootCommand(mcpproxy.Run).Execute(); err != nil {
		panic(err)
	}
}

func newRootCommand(run proxyRunnerFunc) *cobra.Command {
	var listen string
	var tlsListen string
	var noAutoTLS bool
	var tlsHost string
	var tlsDirectoryURL string
	var tlsAcceptTOS bool
	var tlsCertFile string
	var tlsKeyFile string
	var dataPath string
	var repositoryBackend string
	var repositoryDSN string
	var refreshTokenGracePeriod string
	var externalURL string
	var googleClientID string
	var googleClientSecret string
	var googleAllowedUsers string
	var googleAllowedWorkspaces string
	var githubURL string
	var githubAPIURL string
	var githubClientID string
	var githubClientSecret string
	var githubAllowedUsers string
	var githubAllowedOrgs string
	var oidcConfigurationURL string
	var oidcClientID string
	var oidcClientSecret string
	var oidcScopes string
	var oidcUserIDField string
	var oidcProviderName string
	var oidcAllowedUsers string
	var oidcAllowedUsersGlob string
	var oidcAllowedAttributes string
	var oidcAllowedAttributesGlob string
	var oidcPrompt string
	var oidcAllowUnverifiedEmail bool
	var noProviderAutoSelect bool
	var password string
	var passwordHash string
	var proxyBearerToken string
	var forwardAuthorizationHeader bool
	var proxyHeaders string
	var headerMapping string
	var headerMappingBase string
	var consentTitle string
	var consentDescription string
	var httpStreamingOnly bool
	var logClientIP bool
	var jwtBearerAllowedSubjects string
	var trustedProxies string

	rootCmd := &cobra.Command{
		Use: "mcp-warp",
		PreRunE: func(cmd *cobra.Command, args []string) error {
			duration, err := time.ParseDuration(refreshTokenGracePeriod)
			if err != nil || duration < 0 {
				return fmt.Errorf("invalid refresh-token-grace-period %q: expected a non-negative duration such as 60s or 2m", refreshTokenGracePeriod)
			}
			if strings.TrimSpace(jwtBearerAllowedSubjects) != "" && len(parseAttributeMap(jwtBearerAllowedSubjects)) == 0 {
				return fmt.Errorf("invalid jwt-bearer-allowed-subjects %q: expected issuer=subject pairs", jwtBearerAllowedSubjects)
			}
			for _, entry := range splitWithEscapes(jwtBearerAllowedSubjects, ",") {
				// A line break inside an entry means the comma between two entries is missing.
				if entry != "" && (len(parseAttributeMap(entry)) == 0 || strings.Contains(entry, "\n")) {
					return fmt.Errorf("invalid jwt-bearer-allowed-subjects entry %q: expected comma-separated issuer=subject pairs", entry)
				}
			}
			repository.RefreshTokenGracePeriod = duration
			return nil
		},
		Run: func(cmd *cobra.Command, args []string) {
			googleAllowedUsersList := splitCSV(googleAllowedUsers)
			googleAllowedWorkspacesList := splitCSV(googleAllowedWorkspaces)
			githubAllowedUsersList := splitCSV(githubAllowedUsers)
			githubAllowedOrgsList := splitCSV(githubAllowedOrgs)
			oidcAllowedUsersList := splitCSV(oidcAllowedUsers)

			var oidcAllowedUsersGlobList []string
			if oidcAllowedUsersGlob != "" {
				oidcAllowedUsersGlobList = splitWithEscapes(oidcAllowedUsersGlob, ",")
			}

			oidcAllowedAttributesMap := parseAttributeMap(oidcAllowedAttributes)
			oidcAllowedAttributesGlobMap := parseAttributeMap(oidcAllowedAttributesGlob)

			oidcScopesList := splitCSV(oidcScopes)
			if len(oidcScopesList) == 0 {
				oidcScopesList = []string{"openid", "profile", "email"}
			}

			trustedProxiesList := splitCSV(trustedProxies)
			proxyHeadersList := splitCSV(proxyHeaders)

			headerMappingMap := parseHeaderMapping(headerMapping)

			if err := run(
				listen,
				tlsListen,
				(!noAutoTLS) || tlsCertFile != "" || tlsKeyFile != "",
				tlsHost,
				tlsDirectoryURL,
				tlsAcceptTOS,
				tlsCertFile,
				tlsKeyFile,
				dataPath,
				repositoryBackend,
				repositoryDSN,
				externalURL,
				googleClientID,
				googleClientSecret,
				googleAllowedUsersList,
				googleAllowedWorkspacesList,
				githubURL,
				githubAPIURL,
				githubClientID,
				githubClientSecret,
				githubAllowedUsersList,
				githubAllowedOrgsList,
				oidcConfigurationURL,
				oidcClientID,
				oidcClientSecret,
				oidcScopesList,
				oidcUserIDField,
				oidcProviderName,
				oidcAllowedUsersList,
				oidcAllowedUsersGlobList,
				oidcAllowedAttributesMap,
				oidcAllowedAttributesGlobMap,
				oidcPrompt,
				oidcAllowUnverifiedEmail,
				noProviderAutoSelect,
				password,
				passwordHash,
				trustedProxiesList,
				proxyHeadersList,
				proxyBearerToken,
				forwardAuthorizationHeader,
				args,
				httpStreamingOnly,
				headerMappingMap,
				headerMappingBase,
				consentTitle,
				consentDescription,
				logClientIP,
				parseAttributeMap(jwtBearerAllowedSubjects),
			); err != nil {
				panic(err)
			}
		},
	}

	rootCmd.Flags().StringVar(&listen, "listen", getEnvWithDefault("LISTEN", ":80"), "Address to listen on")
	rootCmd.Flags().StringVar(&tlsListen, "tls-listen", getEnvWithDefault("TLS_LISTEN", ":443"), "Address to listen on for TLS")
	rootCmd.Flags().BoolVar(&noAutoTLS, "no-auto-tls", getEnvBoolWithDefault("NO_AUTO_TLS", false), "Disable automatic TLS host detection from externalURL")
	rootCmd.Flags().StringVarP(&tlsHost, "tls-host", "H", getEnvWithDefault("TLS_HOST", ""), "Host name for automatic TLS certificate provisioning")
	rootCmd.Flags().StringVar(&tlsDirectoryURL, "tls-directory-url", getEnvWithDefault("TLS_DIRECTORY_URL", "https://acme-v02.api.letsencrypt.org/directory"), "ACME directory URL for TLS certificates")
	rootCmd.Flags().BoolVar(&tlsAcceptTOS, "tls-accept-tos", getEnvBoolWithDefault("TLS_ACCEPT_TOS", false), "Accept TLS terms of service")
	rootCmd.Flags().StringVar(&tlsCertFile, "tls-cert-file", getEnvWithDefault("TLS_CERT_FILE", ""), "Path to TLS certificate file (PEM). Requires --tls-key-file")
	rootCmd.Flags().StringVar(&tlsKeyFile, "tls-key-file", getEnvWithDefault("TLS_KEY_FILE", ""), "Path to TLS private key file (PEM). Requires --tls-cert-file")
	rootCmd.Flags().StringVarP(&dataPath, "data-path", "d", getEnvWithDefault("DATA_PATH", "./data"), "Path to the data directory")
	rootCmd.Flags().StringVar(&repositoryBackend, "repository-backend", getEnvWithDefault("REPOSITORY_BACKEND", "local"), "Repository backend to use: local, sqlite, postgres, or mysql")
	rootCmd.Flags().StringVar(&refreshTokenGracePeriod, "refresh-token-grace-period", getEnvWithDefault("REFRESH_TOKEN_GRACE_PERIOD", "60s"), "Refresh token rotation retry grace period (e.g. 60s, 2m; 0 disables grace)")
	rootCmd.Flags().StringVar(&repositoryDSN, "repository-dsn", getEnvWithDefault("REPOSITORY_DSN", ""), "DSN passed directly to the SQL driver (required when repository-backend is sqlite/postgres/mysql)")
	rootCmd.Flags().StringVarP(&externalURL, "external-url", "e", getEnvWithDefault("EXTERNAL_URL", "http://localhost"), "External URL for the proxy")

	// Google OAuth configuration
	rootCmd.Flags().StringVar(&googleClientID, "google-client-id", getEnvWithDefault("GOOGLE_CLIENT_ID", ""), "Google OAuth client ID")
	rootCmd.Flags().StringVar(&googleClientSecret, "google-client-secret", getEnvWithDefault("GOOGLE_CLIENT_SECRET", ""), "Google OAuth client secret")
	rootCmd.Flags().StringVar(&googleAllowedUsers, "google-allowed-users", getEnvWithDefault("GOOGLE_ALLOWED_USERS", ""), "Comma-separated list of allowed Google users (emails)")
	rootCmd.Flags().StringVar(&googleAllowedWorkspaces, "google-allowed-workspaces", getEnvWithDefault("GOOGLE_ALLOWED_WORKSPACES", ""), "Comma-separated list of allowed Google workspaces")

	// GitHub OAuth configuration
	rootCmd.Flags().StringVar(&githubURL, "github-url", getEnvWithDefault("GITHUB_URL", ""), "GitHub custom instance URL (eg https://github.example.com)")
	rootCmd.Flags().StringVar(&githubAPIURL, "github-api-url", getEnvWithDefault("GITHUB_API_URL", ""), "GitHub custom API URL (eg https://github.example.com/api/v3).")
	rootCmd.Flags().StringVar(&githubClientID, "github-client-id", getEnvWithDefault("GITHUB_CLIENT_ID", ""), "GitHub OAuth client ID")
	rootCmd.Flags().StringVar(&githubClientSecret, "github-client-secret", getEnvWithDefault("GITHUB_CLIENT_SECRET", ""), "GitHub OAuth client secret")
	rootCmd.Flags().StringVar(&githubAllowedUsers, "github-allowed-users", getEnvWithDefault("GITHUB_ALLOWED_USERS", ""), "Comma-separated list of allowed GitHub users (usernames)")
	rootCmd.Flags().StringVar(&githubAllowedOrgs, "github-allowed-orgs", getEnvWithDefault("GITHUB_ALLOWED_ORGS", ""), "Comma-separated list of allowed GitHub organizations. You can also restrict access to specific teams using the format `Org:Team`")

	// OIDC configuration
	rootCmd.Flags().StringVar(&oidcConfigurationURL, "oidc-configuration-url", getEnvWithDefault("OIDC_CONFIGURATION_URL", ""), "OIDC configuration URL")
	rootCmd.Flags().StringVar(&oidcClientID, "oidc-client-id", getEnvWithDefault("OIDC_CLIENT_ID", ""), "OIDC client ID")
	rootCmd.Flags().StringVar(&oidcClientSecret, "oidc-client-secret", getEnvWithDefault("OIDC_CLIENT_SECRET", ""), "OIDC client secret")
	rootCmd.Flags().StringVar(&oidcScopes, "oidc-scopes", getEnvWithDefault("OIDC_SCOPES", "openid,profile,email"), "Comma-separated list of OIDC scopes")
	rootCmd.Flags().StringVar(&oidcUserIDField, "oidc-user-id-field", getEnvWithDefault("OIDC_USER_ID_FIELD", "/email"), "JSON pointer to user ID field in userinfo endpoint response")
	rootCmd.Flags().StringVar(&oidcProviderName, "oidc-provider-name", getEnvWithDefault("OIDC_PROVIDER_NAME", "OIDC"), "Display name for OIDC provider")
	rootCmd.Flags().StringVar(&oidcAllowedUsers, "oidc-allowed-users", getEnvWithDefault("OIDC_ALLOWED_USERS", ""), "Comma-separated list of allowed OIDC users")
	rootCmd.Flags().StringVar(&oidcAllowedUsersGlob, "oidc-allowed-users-glob", getEnvWithDefault("OIDC_ALLOWED_USERS_GLOB", ""), "Comma-separated list of glob patterns for allowed OIDC users")
	rootCmd.Flags().StringVar(&oidcAllowedAttributes, "oidc-allowed-attributes", getEnvWithDefault("OIDC_ALLOWED_ATTRIBUTES", ""), "Comma-separated list of allowed attribute key=value pairs (e.g., /groups=admin,/roles=editor). Keys are JSON pointers.")
	rootCmd.Flags().StringVar(&oidcAllowedAttributesGlob, "oidc-allowed-attributes-glob", getEnvWithDefault("OIDC_ALLOWED_ATTRIBUTES_GLOB", ""), "Comma-separated list of attribute key=pattern pairs for glob matching (e.g., /groups=*-admins,/email=*@example.com). Keys are JSON pointers.")
	rootCmd.Flags().StringVar(&oidcPrompt, "oidc-prompt", getEnvWithDefault("OIDC_PROMPT", ""), "Value to send as the OIDC `prompt` parameter on /authorize (e.g. `login` to force re-authentication, `consent` to force consent, `select_account`, `none`). Empty disables.")
	rootCmd.Flags().BoolVar(&oidcAllowUnverifiedEmail, "oidc-allow-unverified-email", getEnvBoolWithDefault("OIDC_ALLOW_UNVERIFIED_EMAIL", false), "Match OIDC allowlists against the email claim even when userinfo does not report email_verified=true. For providers that do not send the claim.")

	// JWT bearer grant (RFC 7523)
	rootCmd.Flags().StringVar(&jwtBearerAllowedSubjects, "jwt-bearer-allowed-subjects", getEnvWithDefault("JWT_BEARER_ALLOWED_SUBJECTS", ""), "Comma-separated list of issuer=subject pairs that may exchange a signed JWT for an access token (e.g., https://oidc.example.com=system:serviceaccount:bots:agent). Empty disables the grant.")

	// Password authentication
	rootCmd.Flags().BoolVar(&noProviderAutoSelect, "no-provider-auto-select", getEnvBoolWithDefault("NO_PROVIDER_AUTO_SELECT", false), "Disable auto-redirect when only one OAuth/OIDC provider is configured and no password is set")
	rootCmd.Flags().StringVar(&password, "password", getEnvWithDefault("PASSWORD", ""), "Plain text password for authentication (will be hashed with bcrypt)")
	rootCmd.Flags().StringVar(&passwordHash, "password-hash", getEnvWithDefault("PASSWORD_HASH", ""), "Bcrypt hash of password for authentication")

	// Proxy headers configuration
	rootCmd.Flags().StringVar(&proxyBearerToken, "proxy-bearer-token", getEnvWithDefault("PROXY_BEARER_TOKEN", ""), "Bearer token to add to Authorization header when proxying requests")
	rootCmd.Flags().BoolVar(&forwardAuthorizationHeader, "proxy-forward-authorization", getEnvBoolWithDefault("PROXY_FORWARD_AUTHORIZATION", false), "Forward the incoming Authorization bearer token to the backend after validation")
	rootCmd.Flags().StringVar(&trustedProxies, "trusted-proxies", getEnvWithDefault("TRUSTED_PROXIES", ""), "Comma-separated list of trusted proxies (IP addresses or CIDR ranges)")
	rootCmd.Flags().StringVar(&proxyHeaders, "proxy-headers", getEnvWithDefault("PROXY_HEADERS", ""), "Comma-separated list of headers to add when proxying requests (format: Header1:Value1,Header2:Value2)")
	rootCmd.Flags().BoolVar(&httpStreamingOnly, "http-streaming-only", getEnvBoolWithDefault("HTTP_STREAMING_ONLY", false), "Reject SSE (GET) requests and keep the backend in HTTP streaming-only mode")
	rootCmd.Flags().StringVar(&headerMapping, "header-mapping", getEnvWithDefault("HEADER_MAPPING", ""), "Comma-separated mapping of JSON pointer paths to header names (e.g., /email:X-Forwarded-Email,/preferred_username:X-Forwarded-User)")
	rootCmd.Flags().StringVar(&headerMappingBase, "header-mapping-base", getEnvWithDefault("HEADER_MAPPING_BASE", "/userinfo"), "JSON pointer base path for header mapping claims lookup (e.g., /userinfo or /)")

	rootCmd.Flags().BoolVar(&logClientIP, "log-client-ip", getEnvBoolWithDefault("LOG_CLIENT_IP", true), "Include the client IP address in request logs (set to false to omit it)")

	rootCmd.Flags().StringVar(&consentTitle, "consent-title", getEnvWithDefault("CONSENT_TITLE", ""), "Optional title shown on the OAuth consent page")
	rootCmd.Flags().StringVar(&consentDescription, "consent-description", getEnvWithDefault("CONSENT_DESCRIPTION", ""), "Optional explanation shown on the OAuth consent page")

	return rootCmd
}
