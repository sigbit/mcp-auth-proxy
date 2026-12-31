package mcpproxy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestRecoveryLogsInterruptedStreamAsInfo(t *testing.T) {
	tests := []struct {
		name  string
		panic any
		level zapcore.Level
	}{
		{"interrupted stream is an ordinary event", http.ErrAbortHandler, zapcore.InfoLevel},
		{"real panic stays an error", errors.New("boom"), zapcore.ErrorLevel},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, logs := observer.New(zapcore.DebugLevel)
			var recovered any
			router := gin.New()
			router.Use(recoveryWithZap(zap.New(core), false, func(_ *gin.Context, err any) { recovered = err }))
			router.GET("/", func(*gin.Context) { panic(tt.panic) })

			router.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))

			require.Equal(t, tt.panic, recovered)
			require.Equal(t, 1, logs.Len())
			require.Equal(t, tt.level, logs.All()[0].Level)
		})
	}
}
