package utils

import (
	"errors"

	"github.com/ory/fosite"
	"go.uber.org/zap"
)

func Err(wrapped error) []zap.Field {
	// fosite wraps its errors with a stack trace, so a type assertion is not enough.
	if err := (*fosite.RFC6749Error)(nil); errors.As(wrapped, &err) {
		return []zap.Field{
			zap.String("error", err.ErrorField),
			zap.String("description", err.DescriptionField),
			zap.String("hint", err.HintField),
			zap.Int("code", err.CodeField),
			zap.String("debug", err.DebugField),
		}
	}
	return []zap.Field{zap.Error(wrapped)}
}
