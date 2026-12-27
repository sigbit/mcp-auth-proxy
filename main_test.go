package main

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sigbit/mcp-auth-proxy/v2/pkg/repository"
)

func TestSplitWithEscapes(t *testing.T) {
	testCases := []struct {
		name      string
		input     string
		delimiter string
		expected  []string
	}{
		{
			name:      "simple comma split",
			input:     "a,b,c",
			delimiter: ",",
			expected:  []string{"a", "b", "c"},
		},
		{
			name:      "escaped comma",
			input:     "a,b\\,c,d",
			delimiter: ",",
			expected:  []string{"a", "b,c", "d"},
		},
		{
			name:      "email with escaped comma",
			input:     "user@domain.com\\,backup,*@example.org",
			delimiter: ",",
			expected:  []string{"user@domain.com,backup", "*@example.org"},
		},
		{
			name:      "glob pattern with escaped comma",
			input:     "admin.*@company\\,inc.*,*@example.com",
			delimiter: ",",
			expected:  []string{"admin.*@company,inc.*", "*@example.com"},
		},
		{
			name:      "empty string",
			input:     "",
			delimiter: ",",
			expected:  []string{},
		},
		{
			name:      "single item",
			input:     "single",
			delimiter: ",",
			expected:  []string{"single"},
		},
		{
			name:      "no escapes needed",
			input:     "user1@example.com,user2@test.org",
			delimiter: ",",
			expected:  []string{"user1@example.com", "user2@test.org"},
		},
		{
			name:      "multiple escaped commas",
			input:     "a\\,b\\,c,d,e\\,f",
			delimiter: ",",
			expected:  []string{"a,b,c", "d", "e,f"},
		},
		{
			name:      "whitespace trimming",
			input:     "a , b\\,c , d",
			delimiter: ",",
			expected:  []string{"a", "b,c", "d"},
		},
		{
			name:      "different delimiter",
			input:     "a;b\\;c;d",
			delimiter: ";",
			expected:  []string{"a", "b;c", "d"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := splitWithEscapes(tc.input, tc.delimiter)

			if !reflect.DeepEqual(result, tc.expected) {
				t.Errorf("Expected %v, got %v", tc.expected, result)
			}
		})
	}
}

func TestParseAttributeMap(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected map[string][]string
	}{
		{
			name:     "empty string",
			input:    "",
			expected: map[string][]string{},
		},
		{
			name:  "single key-value pair",
			input: "/groups=admin",
			expected: map[string][]string{
				"/groups": {"admin"},
			},
		},
		{
			name:  "multiple values for same key",
			input: "/groups=admin,/groups=users",
			expected: map[string][]string{
				"/groups": {"admin", "users"},
			},
		},
		{
			name:  "multiple keys",
			input: "/groups=admin,/department=engineering",
			expected: map[string][]string{
				"/groups":     {"admin"},
				"/department": {"engineering"},
			},
		},
		{
			name:  "nested key with JSON pointer",
			input: "/org/team=platform",
			expected: map[string][]string{
				"/org/team": {"platform"},
			},
		},
		{
			name:  "glob pattern value",
			input: "/groups=*-admins,/email=*@example.com",
			expected: map[string][]string{
				"/groups": {"*-admins"},
				"/email":  {"*@example.com"},
			},
		},
		{
			name:  "whitespace trimming",
			input: " /groups = admin , /role = editor ",
			expected: map[string][]string{
				"/groups": {"admin"},
				"/role":   {"editor"},
			},
		},
		{
			name:     "invalid format - no equals sign",
			input:    "invalid",
			expected: map[string][]string{},
		},
		{
			name:     "invalid format - empty key",
			input:    "=value",
			expected: map[string][]string{},
		},
		{
			name:     "invalid format - empty value",
			input:    "/key=",
			expected: map[string][]string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := parseAttributeMap(tc.input)
			if !reflect.DeepEqual(result, tc.expected) {
				t.Errorf("Expected %v, got %v", tc.expected, result)
			}
		})
	}
}

func TestParseHeaderMapping(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected map[string]string
	}{
		{
			name:     "empty string",
			input:    "",
			expected: map[string]string{},
		},
		{
			name:  "single mapping",
			input: "/email:X-Forwarded-Email",
			expected: map[string]string{
				"/email": "X-Forwarded-Email",
			},
		},
		{
			name:  "multiple mappings",
			input: "/email:X-Forwarded-Email,/preferred_username:X-Forwarded-User",
			expected: map[string]string{
				"/email":              "X-Forwarded-Email",
				"/preferred_username": "X-Forwarded-User",
			},
		},
		{
			name:  "nested JSON pointer",
			input: "/org/team:X-Forwarded-Team",
			expected: map[string]string{
				"/org/team": "X-Forwarded-Team",
			},
		},
		{
			name:  "whitespace trimming",
			input: " /email : X-Forwarded-Email , /sub : X-Forwarded-Sub ",
			expected: map[string]string{
				"/email": "X-Forwarded-Email",
				"/sub":   "X-Forwarded-Sub",
			},
		},
		{
			name:     "no colon - skipped",
			input:    "invalid",
			expected: map[string]string{},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := parseHeaderMapping(tc.input)
			if !reflect.DeepEqual(result, tc.expected) {
				t.Errorf("Expected %v, got %v", tc.expected, result)
			}
		})
	}
}

func TestGetEnvWithDefault(t *testing.T) {
	testCases := []struct {
		name     string
		key      string
		def      string
		expected string
		setEnv   bool
		envValue string
	}{
		{
			name:     "env var not set",
			key:      "TEST_KEY_NOT_SET",
			def:      "default_value",
			expected: "default_value",
			setEnv:   false,
		},
		{
			name:     "env var set",
			key:      "TEST_KEY_SET",
			def:      "default_value",
			expected: "env_value",
			setEnv:   true,
			envValue: "env_value",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Setup
			if tc.setEnv {
				t.Setenv(tc.key, tc.envValue)
			}

			// Test
			result := getEnvWithDefault(tc.key, tc.def)

			if result != tc.expected {
				t.Errorf("Expected %s, got %s", tc.expected, result)
			}
		})
	}
}

func TestGetEnvBoolWithDefault(t *testing.T) {
	testCases := []struct {
		name     string
		key      string
		def      bool
		expected bool
		setEnv   bool
		envValue string
	}{
		{
			name:     "env var not set - default false",
			key:      "TEST_BOOL_NOT_SET",
			def:      false,
			expected: false,
			setEnv:   false,
		},
		{
			name:     "env var not set - default true",
			key:      "TEST_BOOL_NOT_SET2",
			def:      true,
			expected: true,
			setEnv:   false,
		},
		{
			name:     "env var set to 'true'",
			key:      "TEST_BOOL_TRUE",
			def:      false,
			expected: true,
			setEnv:   true,
			envValue: "true",
		},
		{
			name:     "env var set to 'TRUE'",
			key:      "TEST_BOOL_TRUE_UPPER",
			def:      false,
			expected: true,
			setEnv:   true,
			envValue: "TRUE",
		},
		{
			name:     "env var set to '1'",
			key:      "TEST_BOOL_ONE",
			def:      false,
			expected: true,
			setEnv:   true,
			envValue: "1",
		},
		{
			name:     "env var set to 'false'",
			key:      "TEST_BOOL_FALSE",
			def:      true,
			expected: false,
			setEnv:   true,
			envValue: "false",
		},
		{
			name:     "env var set to '0'",
			key:      "TEST_BOOL_ZERO",
			def:      true,
			expected: false,
			setEnv:   true,
			envValue: "0",
		},
		{
			name:     "env var set to other value",
			key:      "TEST_BOOL_OTHER",
			def:      true,
			expected: false,
			setEnv:   true,
			envValue: "other",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			// Setup
			if tc.setEnv {
				t.Setenv(tc.key, tc.envValue)
			}

			// Test
			result := getEnvBoolWithDefault(tc.key, tc.def)

			if result != tc.expected {
				t.Errorf("Expected %t, got %t", tc.expected, result)
			}
		})
	}
}

func TestSplitCSV(t *testing.T) {
	testCases := []struct {
		name     string
		input    string
		expected []string
	}{
		{
			name:     "empty string",
			input:    "",
			expected: nil,
		},
		{
			name:     "trims values",
			input:    " user1@example.com, user2@example.com ",
			expected: []string{"user1@example.com", "user2@example.com"},
		},
		{
			name:     "keeps empty values",
			input:    "a,,b",
			expected: []string{"a", "", "b"},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			result := splitCSV(tc.input)
			if !reflect.DeepEqual(result, tc.expected) {
				t.Errorf("Expected %v, got %v", tc.expected, result)
			}
		})
	}
}

func TestNewRootCommandConsentText(t *testing.T) {
	for _, tc := range []struct {
		name, envTitle, envDescription string
		args                           []string
		wantTitle, wantDescription     string
	}{
		{name: "environment", envTitle: "Environment title", envDescription: "Environment description", args: []string{"http://backend"}, wantTitle: "Environment title", wantDescription: "Environment description"},
		{name: "flags override environment", envTitle: "Environment title", envDescription: "Environment description", args: []string{"--consent-title", "Flag title", "--consent-description", "Flag description", "http://backend"}, wantTitle: "Flag title", wantDescription: "Flag description"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("CONSENT_TITLE", tc.envTitle)
			t.Setenv("CONSENT_DESCRIPTION", tc.envDescription)
			var gotTitle, gotDescription string
			runner := proxyRunnerFunc(func(listen string,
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
			) error {
				gotTitle = consentTitle
				gotDescription = consentDescription
				return nil
			})

			cmd := newRootCommand(runner)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if gotTitle != tc.wantTitle || gotDescription != tc.wantDescription {
				t.Fatalf("got %q / %q, want %q / %q", gotTitle, gotDescription, tc.wantTitle, tc.wantDescription)
			}
		})
	}
}

func TestNewRootCommand_HTTPStreamingOnlyFlag(t *testing.T) {
	t.Setenv("HTTP_STREAMING_ONLY", "")

	var streamingOnly bool
	var receivedTargets []string
	runner := proxyRunnerFunc(func(listen string,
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
	) error {
		streamingOnly = httpStreamingOnly
		receivedTargets = proxyTarget
		return nil
	})

	cmd := newRootCommand(runner)
	cmd.SetArgs([]string{"--http-streaming-only", "http://backend"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got error: %v", err)
	}

	if !streamingOnly {
		t.Fatalf("expected httpStreamingOnly to be true when flag is set")
	}
	if len(receivedTargets) != 1 || receivedTargets[0] != "http://backend" {
		t.Fatalf("expected proxyTarget to receive CLI args, got %v", receivedTargets)
	}
}

func TestNewRootCommand_HTTPStreamingOnlyFromEnv(t *testing.T) {
	t.Setenv("HTTP_STREAMING_ONLY", "true")

	var streamingOnly bool
	runner := proxyRunnerFunc(func(listen string,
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
	) error {
		streamingOnly = httpStreamingOnly
		return nil
	})

	cmd := newRootCommand(runner)
	cmd.SetArgs([]string{"http://backend"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got error: %v", err)
	}

	if !streamingOnly {
		t.Fatalf("expected httpStreamingOnly to default to true from env var")
	}
}

func TestNewRootCommand_ForwardAuthorizationFlag(t *testing.T) {
	t.Setenv("PROXY_FORWARD_AUTHORIZATION", "")

	var forwardAuthorization bool
	runner := proxyRunnerFunc(func(listen string,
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
	) error {
		forwardAuthorization = forwardAuthorizationHeader
		return nil
	})

	cmd := newRootCommand(runner)
	cmd.SetArgs([]string{"--proxy-forward-authorization", "http://backend"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got error: %v", err)
	}

	if !forwardAuthorization {
		t.Fatalf("expected forwardAuthorizationHeader to be true when flag is set")
	}
}

func TestNewRootCommand_ForwardAuthorizationFromEnv(t *testing.T) {
	t.Setenv("PROXY_FORWARD_AUTHORIZATION", "true")

	var forwardAuthorization bool
	runner := proxyRunnerFunc(func(listen string,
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
	) error {
		forwardAuthorization = forwardAuthorizationHeader
		return nil
	})

	cmd := newRootCommand(runner)
	cmd.SetArgs([]string{"http://backend"})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("expected command to succeed, got error: %v", err)
	}

	if !forwardAuthorization {
		t.Fatalf("expected forwardAuthorizationHeader to default to true from env var")
	}
}

func TestRefreshTokenGracePeriodConfiguration(t *testing.T) {
	original := repository.RefreshTokenGracePeriod
	defer func() { repository.RefreshTokenGracePeriod = original }()
	tests := []struct {
		name, env string
		args      []string
		want      time.Duration
		invalid   bool
	}{
		{name: "default", want: time.Minute},
		{name: "environment", env: "2m", want: 2 * time.Minute},
		{name: "flag overrides environment", env: "2m", args: []string{"--refresh-token-grace-period", "15s"}, want: 15 * time.Second},
		{name: "flag overrides invalid environment", env: "broken", args: []string{"--refresh-token-grace-period", "10s"}, want: 10 * time.Second},
		{name: "zero", env: "0", want: 0},
		{name: "invalid", env: "sixty seconds", invalid: true},
		{name: "negative", env: "-1s", invalid: true},
		{name: "invalid flag", args: []string{"--refresh-token-grace-period", "abc"}, invalid: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("REFRESH_TOKEN_GRACE_PERIOD", tt.env)
			cmd := newRootCommand(nil)
			if err := cmd.ParseFlags(tt.args); err != nil {
				t.Fatal(err)
			}
			before := repository.RefreshTokenGracePeriod
			err := cmd.PreRunE(cmd, nil)
			if tt.invalid {
				if err == nil {
					t.Fatal("expected invalid duration error")
				}
				if repository.RefreshTokenGracePeriod != before {
					t.Fatal("invalid input changed the grace period")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if repository.RefreshTokenGracePeriod != tt.want {
				t.Fatalf("got %s, want %s", repository.RefreshTokenGracePeriod, tt.want)
			}
		})
	}
}

func TestNewRootCommand_LogClientIP(t *testing.T) {
	cases := []struct {
		name string
		env  string
		args []string
		want bool
	}{
		{name: "default", args: []string{"http://backend"}, want: true},
		{name: "flag false", args: []string{"--log-client-ip=false", "http://backend"}, want: false},
		{name: "env false", env: "false", args: []string{"http://backend"}, want: false},
		{name: "flag overrides env", env: "false", args: []string{"--log-client-ip=true", "http://backend"}, want: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LOG_CLIENT_IP", tc.env)

			var got bool
			runner := proxyRunnerFunc(func(listen string,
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
			) error {
				got = logClientIP
				return nil
			})

			cmd := newRootCommand(runner)
			cmd.SetArgs(tc.args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("logClientIP = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestParseAttributeMap_JWTBearerSubjects(t *testing.T) {
	// One entry per line, as loaded from a Kubernetes ConfigMap.
	got := parseAttributeMap("https://a.example=system:serviceaccount:bots:agent,\nhttps://a.example=system:serviceaccount:ci:runner,\nhttps://b.example=repo:org/app:ref:refs/heads/main\n")
	want := map[string][]string{
		"https://a.example": {"system:serviceaccount:bots:agent", "system:serviceaccount:ci:runner"},
		"https://b.example": {"repo:org/app:ref:refs/heads/main"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}

	cmd := newRootCommand(nil)
	if err := cmd.ParseFlags([]string{"--jwt-bearer-allowed-subjects", "https://a.example"}); err != nil {
		t.Fatal(err)
	}
	if err := cmd.PreRunE(cmd, nil); err == nil {
		t.Fatal("expected an error for a value without issuer=subject pairs")
	}
}

func TestNewRootCommand_JWTBearerAllowedSubjects(t *testing.T) {
	const value = "https://oidc.cluster-a/id/1=system:serviceaccount:bots:agent,\n" +
		"https://oidc.cluster-a/id/1=system:serviceaccount:ci:runner,\n" +
		"https://oidc.cluster-b/id/2=system:serviceaccount:bots:agent\n"
	want := map[string][]string{
		"https://oidc.cluster-a/id/1": {"system:serviceaccount:bots:agent", "system:serviceaccount:ci:runner"},
		"https://oidc.cluster-b/id/2": {"system:serviceaccount:bots:agent"},
	}

	// The subjects are the runner's last parameter.
	var got map[string][]string
	runnerType := reflect.TypeOf(proxyRunnerFunc(nil))
	runner := reflect.MakeFunc(runnerType, func(args []reflect.Value) []reflect.Value {
		got = args[len(args)-1].Interface().(map[string][]string)
		return []reflect.Value{reflect.Zero(runnerType.Out(0))}
	}).Interface().(proxyRunnerFunc)

	for _, source := range []string{"env", "flag"} {
		t.Run(source, func(t *testing.T) {
			got = nil
			args := []string{"http://backend"}
			if source == "env" {
				t.Setenv("JWT_BEARER_ALLOWED_SUBJECTS", value)
			} else {
				t.Setenv("JWT_BEARER_ALLOWED_SUBJECTS", "")
				args = append([]string{"--jwt-bearer-allowed-subjects", value}, args...)
			}
			cmd := newRootCommand(runner)
			cmd.SetArgs(args)
			if err := cmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got %v, want %v", got, want)
			}
		})
	}
}

func TestNewRootCommand_JWTBearerAllowedSubjectsMalformed(t *testing.T) {
	const valid = "https://oidc.cluster-a=agent"
	for name, tc := range map[string]struct{ value, wantInError string }{
		"no equals sign":        {valid + ",https://oidc.cluster-b", `"https://oidc.cluster-b"`},
		"no subject":            {valid + ",https://oidc.cluster-b=", `"https://oidc.cluster-b="`},
		"no issuer":             {"=runner," + valid, `"=runner"`},
		"missing comma":         {valid + "\nhttps://oidc.cluster-b=runner", "cluster-b"},
		"only commas":           {",,", "expected issuer=subject pairs"},
		"trailing comma is ok":  {valid + ",\n", ""},
		"whitespace only is ok": {" \n", ""},
	} {
		t.Run(name, func(t *testing.T) {
			// PreRunE does the validation, so the proxy is never started.
			t.Setenv("JWT_BEARER_ALLOWED_SUBJECTS", tc.value)
			cmd := newRootCommand(nil)
			err := cmd.PreRunE(cmd, nil)
			if tc.wantInError == "" {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantInError) {
				t.Fatalf("got error %v, want one containing %s", err, tc.wantInError)
			}
		})
	}
}
