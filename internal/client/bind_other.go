//go:build !linux && !darwin

package client

import "wgcoord/internal/wgctl"

func bindToDevice(uintptr, string, string) error { return wgctl.ErrUnsupported }
