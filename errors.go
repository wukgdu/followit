package followit

import (
	"errors"
	"fmt"
	"strings"

	"github.com/wukgdu/followit/internal/engine"
	"github.com/wukgdu/followit/internal/probe"
)

// Sentinel errors returned (wrapped where useful) by the package.
var (
	ErrPermission  = errors.New("followit: permission denied (need root/admin or CAP_NET_RAW)")
	ErrNoAddress   = errors.New("followit: no usable address for target")
	ErrUnsupported = errors.New("followit: unsupported protocol or option on this platform")
	ErrCanceled    = errors.New("followit: canceled")
	ErrInvalidArg  = errors.New("followit: invalid argument")
	// ErrReadFailed reports that a raw ICMP receiver read loop failed after
	// retrying; pending and future probes on that address family return it,
	// and TraceResult.Err, PingResult.Err and MTRReport.Err propagate it as a
	// fatal session/target error.
	ErrReadFailed = engine.ErrReadFailed
)

func wrapPermission(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, ErrPermission) {
		return err
	}
	if probe.IsPermissionError(err) {
		inner := strings.ReplaceAll(err.Error(), "followit: ", "")
		inner = strings.ReplaceAll(inner, "\n", "; ")
		return fmt.Errorf("%w: %s (try sudo, or run: sudo setcap cap_net_raw+ep /path/to/followit)", ErrPermission, inner)
	}
	return err
}

func wrapEngineError(err error) error {
	if err == nil {
		return nil
	}
	return wrapPermission(err)
}
