package utils

import (
	"errors"
	"fmt"
	"testing"

	"github.com/ory/fosite"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestErrUnwrapsFositeErrors(t *testing.T) {
	err := fmt.Errorf("wrapped: %w", fosite.ErrInvalidGrant.WithDebug("issuer unreachable"))
	require.Contains(t, Err(err), zap.String("debug", "issuer unreachable"))

	plain := errors.New("plain")
	require.Equal(t, []zap.Field{zap.Error(plain)}, Err(plain))
}
