package store

// Backup and restore of the server's data directory.
//
// The data directory is more than the JSON document: it also holds the agent
// CA, the policy signing key and the TLS material, all of which an agent's
// trust depends on. Losing them means every enrolled agent must re-enroll, so a
// backup that only copied state.json would be a backup that loses the fleet
// (UPGRADE.md §7, DEPLOYMENT.md §6). The archive therefore covers the directory.
//
// The archive is a gzip-compressed tar of regular files and directories only.
// A link or device node is refused rather than skipped: a backup that quietly
// omits what a link points at is one an operator would only discover during a
// restore. Restore refuses the same member types, so a hand-made or tampered
// archive cannot write outside the restore target or plant a link that a later
// write would follow.

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Snapshot summarises a backup or a restore: how many regular files the archive
// held, how many bytes, and which on-disk schema version they were written for.
type Snapshot struct {
	Files        int
	Bytes        int64
	StateVersion int
}

// Backup writes the whole data directory to dest as a gzip-compressed tar and
// returns what it captured. The archive is written to a temporary file and
// renamed into place, so an interrupted backup leaves no half-written archive
// where a complete one is expected.
//
// The store mutex is held while the files are read, so the copy of state.json
// is one the server would have written: persist replaces the document by
// renaming a complete temporary file, never by writing in place.
func (s *Store) Backup(dest string) (Snapshot, error) {
	if s.dir == "" {
		return Snapshot{}, errors.New("an in-memory store has no data directory to back up")
	}
	if dest == "" {
		return Snapshot{}, errors.New("a backup destination is required")
	}
	absDest, err := filepath.Abs(dest)
	if err != nil {
		return Snapshot{}, fmt.Errorf("resolving %s: %w", dest, err)
	}
	absDir, err := filepath.Abs(s.dir)
	if err != nil {
		return Snapshot{}, fmt.Errorf("resolving %s: %w", s.dir, err)
	}
	inside, err := isWithin(absDir, absDest)
	if err != nil {
		return Snapshot{}, fmt.Errorf("resolving %s: %w", dest, err)
	}
	if inside {
		// The walk below would read the archive being written, so the backup
		// would hold a truncated copy of itself. Refusing costs the operator
		// one flag; a silently self-containing backup is discovered only when
		// it is needed.
		return Snapshot{}, fmt.Errorf("backup destination %s is inside the data directory %s; write the archive outside it", absDest, absDir)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	tmp, err := os.CreateTemp(filepath.Dir(absDest), ".backup-*")
	if err != nil {
		return Snapshot{}, fmt.Errorf("creating temporary backup file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename

	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return Snapshot{}, fmt.Errorf("securing temporary backup file: %w", err)
	}

	gz := gzip.NewWriter(tmp)
	tw := tar.NewWriter(gz)
	snap := Snapshot{StateVersion: s.state.SchemaVersion}

	walkErr := filepath.WalkDir(s.dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(s.dir, p)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		name := filepath.ToSlash(rel)
		info, err := d.Info()
		if err != nil {
			return err
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			return fmt.Errorf("%s is a symbolic link; the data directory must hold real files, so a backup would not capture what it points to", p)
		case d.IsDir():
			return tw.WriteHeader(&tar.Header{
				Typeflag: tar.TypeDir,
				Name:     name + "/",
				Mode:     0o700,
				ModTime:  info.ModTime(),
			})
		case info.Mode().IsRegular():
			hdr, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			// Ownership is not part of the archive: a restore must not try to
			// recreate the account it ran as on another host.
			hdr.Name = name
			hdr.Mode = 0o600
			hdr.Uid, hdr.Gid, hdr.Uname, hdr.Gname = 0, 0, "", ""
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			n, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			snap.Files++
			snap.Bytes += n
			return nil
		default:
			return fmt.Errorf("%s is not a regular file or directory; refusing to back it up", p)
		}
	})
	if walkErr != nil {
		tw.Close()
		gz.Close()
		tmp.Close()
		return Snapshot{}, fmt.Errorf("archiving %s: %w", s.dir, walkErr)
	}

	if err := tw.Close(); err != nil {
		gz.Close()
		tmp.Close()
		return Snapshot{}, fmt.Errorf("finishing archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		tmp.Close()
		return Snapshot{}, fmt.Errorf("finishing compressed archive: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return Snapshot{}, fmt.Errorf("syncing backup: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return Snapshot{}, fmt.Errorf("closing backup: %w", err)
	}
	if err := os.Rename(tmpName, absDest); err != nil {
		return Snapshot{}, fmt.Errorf("writing backup %s: %w", absDest, err)
	}
	return snap, nil
}

// Restore replaces the data directory dir with the contents of the archive src.
//
// The archive is unpacked into a staging directory beside the target and only
// moved into place once every member has been accepted and the document's
// schema version is one this build understands. The target must be absent or
// empty, so a restore cannot silently merge two servers' state or overwrite a
// data directory an operator is still running from.
func Restore(src, dir string) (Snapshot, error) {
	if src == "" {
		return Snapshot{}, errors.New("a snapshot to restore is required")
	}
	if dir == "" {
		return Snapshot{}, errors.New("a data directory is required")
	}
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return Snapshot{}, fmt.Errorf("resolving %s: %w", dir, err)
	}

	// The target is inspected before anything is unpacked: refusing after the
	// extraction would do the work for nothing and leave a staging directory
	// beside a data directory the server may still be running from.
	existed := false
	entries, err := os.ReadDir(absDir)
	switch {
	case err == nil:
		if len(entries) > 0 {
			return Snapshot{}, fmt.Errorf("data directory %s is not empty: stop the server and move its contents aside before restoring", absDir)
		}
		existed = true
	case !errors.Is(err, os.ErrNotExist):
		return Snapshot{}, fmt.Errorf("inspecting %s: %w", absDir, err)
	}

	f, err := os.Open(src)
	if err != nil {
		return Snapshot{}, fmt.Errorf("opening snapshot: %w", err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return Snapshot{}, fmt.Errorf("reading snapshot %s: %w", src, err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)

	// The staging directory sits beside the target so the final move is a
	// rename on the same filesystem rather than a copy.
	if err := os.MkdirAll(filepath.Dir(absDir), 0o700); err != nil {
		return Snapshot{}, fmt.Errorf("preparing restore target: %w", err)
	}
	staging, err := os.MkdirTemp(filepath.Dir(absDir), ".restore-*")
	if err != nil {
		return Snapshot{}, fmt.Errorf("creating staging directory: %w", err)
	}
	defer os.RemoveAll(staging) // no-op after a successful rename

	snap := Snapshot{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Snapshot{}, fmt.Errorf("reading snapshot %s: %w", src, err)
		}
		name, err := cleanMemberName(hdr.Name)
		if err != nil {
			return Snapshot{}, fmt.Errorf("snapshot entry %q: %w", hdr.Name, err)
		}
		target := filepath.Join(staging, filepath.FromSlash(name))
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o700); err != nil {
				return Snapshot{}, fmt.Errorf("creating %s: %w", name, err)
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
				return Snapshot{}, fmt.Errorf("creating %s: %w", name, err)
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
			if err != nil {
				return Snapshot{}, fmt.Errorf("writing %s: %w", name, err)
			}
			n, copyErr := io.Copy(out, tr)
			closeErr := out.Close()
			if copyErr != nil {
				return Snapshot{}, fmt.Errorf("writing %s: %w", name, copyErr)
			}
			if closeErr != nil {
				return Snapshot{}, fmt.Errorf("writing %s: %w", name, closeErr)
			}
			snap.Files++
			snap.Bytes += n
		default:
			return Snapshot{}, fmt.Errorf("snapshot entry %q is not a regular file or directory; refusing to restore it", hdr.Name)
		}
	}

	// Validate the document before anything is moved into place: a snapshot
	// this build cannot read is restored by the version that wrote it, not by
	// a server that would fail to start afterwards.
	raw, err := os.ReadFile(filepath.Join(staging, stateFileName))
	if err != nil {
		return Snapshot{}, fmt.Errorf("snapshot has no %s in its root: %w", stateFileName, err)
	}
	var doc state
	if err := json.Unmarshal(raw, &doc); err != nil {
		return Snapshot{}, fmt.Errorf("snapshot %s is not valid JSON: %w", stateFileName, err)
	}
	if !supportedStateVersion(doc.SchemaVersion) {
		return Snapshot{}, fmt.Errorf("snapshot %s has schema version %d, this build supports %d to %d: restore it with the server version that wrote it",
			stateFileName, doc.SchemaVersion, minStateVersion, schemaVersion)
	}
	snap.StateVersion = doc.SchemaVersion

	// os.Remove refuses a non-empty directory, so a server started between the
	// check above and now keeps its directory instead of losing it underneath.
	if existed {
		if err := os.Remove(absDir); err != nil {
			return Snapshot{}, fmt.Errorf("data directory %s is no longer empty: %w", absDir, err)
		}
	}
	if err := os.Rename(staging, absDir); err != nil {
		return Snapshot{}, fmt.Errorf("moving the restored data directory into place: %w", err)
	}
	return snap, nil
}

// isWithin reports whether child is parent itself or lies below it.
func isWithin(parent, child string) (bool, error) {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false, err
	}
	if rel == "." {
		return true, nil
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)), nil
}

// cleanMemberName returns the relative path an archive member writes to,
// refusing anything that would escape the restore target.
func cleanMemberName(name string) (string, error) {
	slash := strings.ReplaceAll(name, "\\", "/")
	if slash == "" {
		return "", errors.New("empty path")
	}
	if path.IsAbs(slash) || strings.HasPrefix(slash, "/") {
		return "", errors.New("absolute path")
	}
	if len(slash) >= 2 && slash[1] == ':' {
		return "", errors.New("absolute path")
	}
	clean := path.Clean(slash)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", errors.New("path escapes the data directory")
	}
	return clean, nil
}
