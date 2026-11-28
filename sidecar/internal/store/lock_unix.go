// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package store

import (
	"errors"
	"os"
	"syscall"
)

// acquire takes an exclusive advisory lock on the file at path, made when it is not
// there, without waiting. The lock ends when the returned file is closed or the
// process ends.
func acquire(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) {
			return nil, ErrLocked
		}
		return nil, err
	}
	return f, nil
}
