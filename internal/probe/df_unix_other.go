//go:build unix && !linux && !darwin

package probe

import (
	"syscall"

	"github.com/wukgdu/followit/internal/engine"
)

// applyDF is best-effort on platforms without a configured DF sockopt.
func applyDF(engine.Family, syscall.RawConn) error { return nil }
