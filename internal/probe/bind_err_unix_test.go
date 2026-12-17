//go:build unix

package probe

import "syscall"

func testBindInUseErr() error { return syscall.EADDRINUSE }
