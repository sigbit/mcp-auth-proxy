package mcpproxy

import (
	"time"

	ginzap "github.com/gin-contrib/zap"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

// clientIPField is the key ginzap uses for the client IP address.
const clientIPField = "ip"

// requestLogger returns the access log middleware. When logClientIP is false,
// the client IP address is left out of every request log entry.
func requestLogger(logger *zap.Logger, logClientIP bool) gin.HandlerFunc {
	if !logClientIP {
		logger = logger.WithOptions(zap.WrapCore(func(core zapcore.Core) zapcore.Core {
			return &dropFieldsCore{Core: core, keys: map[string]struct{}{clientIPField: {}}}
		}))
	}
	return ginzap.GinzapWithConfig(logger, &ginzap.Config{
		TimeFormat:   time.RFC3339,
		UTC:          true,
		DefaultLevel: zapcore.InfoLevel,
		Context: func(c *gin.Context) []zapcore.Field {
			if subject, exists := c.Get("subject"); exists {
				return []zapcore.Field{zap.Any("subject", subject)}
			}
			return nil
		},
	})
}

// dropFieldsCore is a zapcore.Core that removes fields with the given keys
// before passing entries to the wrapped core. ginzap always adds the client
// IP, so it has to be removed at the core level.
type dropFieldsCore struct {
	zapcore.Core
	keys map[string]struct{}
}

func (c *dropFieldsCore) With(fields []zapcore.Field) zapcore.Core {
	return &dropFieldsCore{Core: c.Core.With(c.filter(fields)), keys: c.keys}
}

func (c *dropFieldsCore) Check(ent zapcore.Entry, ce *zapcore.CheckedEntry) *zapcore.CheckedEntry {
	if c.Enabled(ent.Level) {
		return ce.AddCore(ent, c)
	}
	return ce
}

func (c *dropFieldsCore) Write(ent zapcore.Entry, fields []zapcore.Field) error {
	return c.Core.Write(ent, c.filter(fields))
}

func (c *dropFieldsCore) filter(fields []zapcore.Field) []zapcore.Field {
	filtered := make([]zapcore.Field, 0, len(fields))
	for _, f := range fields {
		if _, drop := c.keys[f.Key]; !drop {
			filtered = append(filtered, f)
		}
	}
	return filtered
}
