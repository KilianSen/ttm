package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// fileLock is an exclusive advisory lock on a file (flock / LockFileEx). The OS
// releases it when the process dies, so a crash never leaves a stale lock.
type fileLock struct{ f *os.File }

var errLocked = errors.New("locked by another process")

// tryLock takes the lock without waiting. It returns errLocked only when another
// process holds the lock; any other failure is returned as is.
func tryLock(path string) (*fileLock, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockFile(f, false); err != nil {
		f.Close()
		if isLockBusy(err) {
			return nil, errLocked
		}
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}
	return &fileLock{f: f}, nil
}

// waitLock takes the lock, waiting up to timeout.
func waitLock(path string, timeout time.Duration) (*fileLock, error) {
	deadline := time.Now().Add(timeout)
	for {
		l, err := tryLock(path)
		if !errors.Is(err, errLocked) || time.Now().After(deadline) {
			return l, err
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (l *fileLock) Unlock() {
	if l != nil && l.f != nil {
		unlockFile(l.f)
		l.f.Close()
		l.f = nil
	}
}

func daemonLockPath() string { return filepath.Join(stateDir(), "daemon.lock") }
func configLockPath() string { return filepath.Join(configDir(), ".config.lock") }

// lockConfigCmd holds the config lock for the rest of a short CLI command that
// reads, changes and saves config.json. Returns the unlock func.
func lockConfigCmd() func() {
	l, err := waitLock(configLockPath(), 15*time.Second)
	if errors.Is(err, errLocked) {
		fmt.Fprintln(os.Stderr, "ttm: config is busy (another ttm is changing it)")
		os.Exit(1)
	} else if err != nil {
		fmt.Fprintln(os.Stderr, "ttm: config lock:", err)
		os.Exit(1)
	}
	return l.Unlock
}

// updateConfig is the only way to change config.json: load, modify and save
// under an exclusive lock, so concurrent ttm processes (CLI, daemon, remote
// commands) never undo each other's changes.
func updateConfig(fn func(c *Config) error) (*Config, error) {
	l, err := waitLock(configLockPath(), 10*time.Second)
	if err != nil {
		return nil, err
	}
	defer l.Unlock()
	c, err := loadConfig()
	if err != nil {
		return nil, err
	}
	if err := fn(c); err != nil {
		return nil, err
	}
	return c, saveConfig(c)
}
