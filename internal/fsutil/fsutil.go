// Package fsutil holds the file operations the client and the relay need to keep state safely.
package fsutil

import (
	"errors"
	"io"
	"os"
	"path/filepath"
)

// WriteFile replaces path with data atomically and durably: a crash leaves either the old or the
// new content, never a truncated file. The file is created with mode 0600.
func WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name()) // no-op after the rename
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		return err
	}
	if err := os.Rename(f.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil { // persist the rename itself
		d.Sync()
		d.Close()
	}
	return nil
}

// ErrLocked means another process holds the lock.
var ErrLocked = errors.New("in use by another process")

// Lock takes an exclusive lock on path+".lock", held until the returned Closer is closed or the
// process exits.
func Lock(path string) (io.Closer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lock(f); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}
