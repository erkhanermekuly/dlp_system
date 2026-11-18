//go:build !linux && !windows

package core

import "errors"

func diskSpace(string) (uint64, uint64, string, error) {
	return 0, 0, "", errors.New("free space is measured on Linux and Windows")
}
