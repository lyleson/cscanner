package store

import "os"

// Dir is the directory this store persists into, or "" for an in-memory store.
// A readiness probe uses it to check the filesystem the next write will touch.
func (s *Store) Dir() string { return s.dir }

// Writable probes the data directory the way a write does: it creates a small
// temporary file in the same directory, writes to it and removes it. Opening the
// state file is not enough, because a read-only mount, a full disk and a
// permission change all look the same to a reader. An in-memory store has
// nothing to write, so it reports success.
func (s *Store) Writable() error {
	if s.dir == "" {
		return nil
	}
	f, err := os.CreateTemp(s.dir, ".ready-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_, writeErr := f.Write([]byte("ready\n"))
	closeErr := f.Close()
	removeErr := os.Remove(name)
	switch {
	case writeErr != nil:
		return writeErr
	case closeErr != nil:
		return closeErr
	default:
		return removeErr
	}
}
