// Package lock provides advisory file locks shared across CLI and server
// processes. All state on disk is mutated while holding an exclusive lock.
package lock

import (
	"os"
	"syscall"
)

// File is an OS file backing a flock.
type File struct {
	file *os.File
}

// Acquire opens (creating if needed) lockPath and takes an exclusive lock.
func Acquire(lockPath string) (*File, error) {
	file, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(file.Fd()), syscall.LOCK_EX); err != nil {
		file.Close()
		return nil, err
	}
	return &File{file: file}, nil
}

// Release unlocks and closes the backing file.
func (f *File) Release() error {
	if f == nil || f.file == nil {
		return nil
	}
	unlockErr := syscall.Flock(int(f.file.Fd()), syscall.LOCK_UN)
	closeErr := f.file.Close()
	f.file = nil
	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
