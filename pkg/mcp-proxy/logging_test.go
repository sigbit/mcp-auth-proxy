package mcpproxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func requestLogFields(t *testing.T, logClientIP bool) map[string]any {
	t.Helper()
	gin.SetMode(gin.TestMode)
	core, logs := observer.New(zap.DebugLevel)

	router := gin.New()
	router.Use(requestLogger(zap.New(core), logClientIP))
	router.GET("/mcp", func(c *gin.Context) {
		c.Set("subject", "user-1")
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodGet, "/mcp?x=1", nil)
	req.RemoteAddr = "203.0.113.7:1234"
	router.ServeHTTP(httptest.NewRecorder(), req)

	entries := logs.All()
	require.Len(t, entries, 1)
	return entries[0].ContextMap()
}

func TestRequestLogger_LogsClientIPByDefault(t *testing.T) {
	fields := requestLogFields(t, true)

	require.Equal(t, "203.0.113.7", fields["ip"])
	require.Equal(t, "user-1", fields["subject"])
}

func TestRequestLogger_OmitsClientIPWhenDisabled(t *testing.T) {
	fields := requestLogFields(t, false)

	require.NotContains(t, fields, "ip")
	require.Equal(t, "/mcp", fields["path"])
	require.Equal(t, "x=1", fields["query"])
	require.Equal(t, "user-1", fields["subject"])
}

func TestDropFieldsCore(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	logger := zap.New(&dropFieldsCore{Core: core, keys: map[string]struct{}{"ip": {}}})

	logger.With(zap.String("ip", "203.0.113.7"), zap.String("keep", "a")).
		Info("msg", zap.String("ip", "198.51.100.1"), zap.String("other", "b"))
	logger.Debug("below level", zap.String("ip", "198.51.100.1"))

	entries := logs.All()
	require.Len(t, entries, 1)
	require.Equal(t, map[string]any{"keep": "a", "other": "b"}, entries[0].ContextMap())
	require.False(t, logger.Core().Enabled(zapcore.DebugLevel))
}
