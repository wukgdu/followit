//go:build windows

package probe

import "golang.org/x/sys/windows"

func testBindInUseErr() error { return windows.WSAEADDRINUSE }
