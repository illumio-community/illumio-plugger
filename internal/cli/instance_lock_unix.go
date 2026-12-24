//go:build !windows

package cli

import (
	"errors"
	"os"
	"syscall"
)

// tryLockFile takes an exclusive advisory lock without waiting. It reports
// false when another process (or another open of the file) holds it.
func tryLockFile(f *os.File) (bool, error) {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return false, nil
	}
	return err == nil, err
}

func unlockInstanceFile(f *os.File) {
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
}
