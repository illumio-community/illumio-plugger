package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// claimInstance makes this process the one orchestrator of a data directory.
// It holds a lock file for as long as the process lives and writes the PID
// file that "plugger reload" reads. A second "plugger run" on the same
// directory is refused: it would take over the PID file and write its own view
// of every plugin to the store, while the first one keeps supervising.
//
// The lock, not the PID file, decides: a PID file left by a process that died
// (or whose PID now belongs to something else) does not block a start.
func claimInstance(dataDir string) (release func(), err error) {
	pidFile := filepath.Join(dataDir, "plugger.pid")
	lock, err := os.OpenFile(filepath.Join(dataDir, "plugger.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, fmt.Errorf("opening lock file: %w", err)
	}
	locked, err := tryLockFile(lock)
	if err != nil {
		lock.Close()
		return nil, fmt.Errorf("locking %s: %w", lock.Name(), err)
	}
	if !locked {
		lock.Close()
		owner := "unknown PID"
		if data, readErr := os.ReadFile(pidFile); readErr == nil && strings.TrimSpace(string(data)) != "" {
			owner = "PID " + strings.TrimSpace(string(data))
		}
		return nil, fmt.Errorf("plugger is already running for %s (%s): use \"plugger reload\" to apply changes, or stop it first", dataDir, owner)
	}

	if err := os.WriteFile(pidFile, []byte(fmt.Sprintf("%d", os.Getpid())), 0644); err != nil {
		unlockInstanceFile(lock)
		lock.Close()
		return nil, fmt.Errorf("writing PID file: %w", err)
	}
	return func() {
		os.Remove(pidFile)
		unlockInstanceFile(lock)
		lock.Close()
	}, nil
}
