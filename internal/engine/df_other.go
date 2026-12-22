//go:build !linux && !darwin && !windows

package engine

func applySocketDF(Family, uintptr) error { return nil }
