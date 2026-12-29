// Package updates builds and serves a self-hosted TUF update repository.
package updates

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/theupdateframework/go-tuf"
	"github.com/theupdateframework/go-tuf/util"
)

const (
	repositoryDir = "repository"
	stagedDir     = "staged"
	targetsDir    = "targets"
	keysDir       = "keys"

	rootMetadataFile = "root.json"
)

var errMissingPassphrase = errors.New("missing passphrase")

// AddOptions describes a target to add to an update repository.
type AddOptions struct {
	// Target is the path to the local file to add. It is copied, never moved.
	Target string
	// Platform is the target platform path segment (for example linux or macos).
	Platform string
	// Name is the target name path segment (for example orbit or osqueryd). It
	// may contain slash-separated components such as extensions/example.
	Name string
	// Version is recorded in the target's custom metadata.
	Version string
	// Channels are the update channels the target is published to.
	Channels []string
}

// Init creates the repository layout and signs an initial TUF root, targets,
// snapshot and timestamp metadata set. Signing keys are encrypted when a
// passphrase is provided in NOOSPHERE_<ROLE>_PASSPHRASE or the legacy
// FLEET_<ROLE>_PASSPHRASE environment variable; otherwise they are stored
// unencrypted so the command stays non-interactive.
func Init(dir string) error {
	if dir == "" {
		return errors.New("update repository path is required")
	}

	rootPath := filepath.Join(dir, repositoryDir, rootMetadataFile)
	if _, err := os.Stat(rootPath); err == nil {
		return fmt.Errorf("update repository already initialized at %q", dir)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat root metadata %q: %w", rootPath, err)
	}

	for _, subdir := range []string{
		repositoryDir,
		filepath.Join(stagedDir, targetsDir),
		keysDir,
	} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0o755); err != nil {
			return fmt.Errorf("create %s directory: %w", subdir, err)
		}
	}

	expires, err := currentExpirations()
	if err != nil {
		return err
	}

	store := tuf.FileSystemStore(dir, passphraseFunc())
	repo, err := newRepo(store)
	if err != nil {
		return fmt.Errorf("load repository: %w", err)
	}
	if err := repo.Init(false); err != nil {
		return fmt.Errorf("initialize repository metadata: %w", err)
	}

	for _, role := range []string{"root", "targets", "snapshot", "timestamp"} {
		if _, err := repo.GenKeyWithExpires(role, expires.root); err != nil {
			return fmt.Errorf("generate %s signing key: %w", role, err)
		}
	}

	// Sign the initial targets metadata and set its expiration. Passing no
	// target paths leaves the target map empty while re-signing the metadata.
	if err := repo.AddTargetsWithExpires(nil, nil, expires.targets); err != nil {
		return fmt.Errorf("initialize targets metadata: %w", err)
	}
	if err := repo.SnapshotWithExpires(expires.snapshot); err != nil {
		return fmt.Errorf("sign snapshot metadata: %w", err)
	}
	if err := repo.TimestampWithExpires(expires.timestamp); err != nil {
		return fmt.Errorf("sign timestamp metadata: %w", err)
	}
	if err := repo.Commit(); err != nil {
		return fmt.Errorf("commit update repository: %w", err)
	}

	return nil
}

// AddTarget copies opts.Target into the repository staging area under every
// requested channel and publishes updated signed targets, snapshot and
// timestamp metadata. Existing targets and channels are preserved.
func AddTarget(dir string, opts AddOptions) error {
	if dir == "" {
		return errors.New("update repository path is required")
	}
	if err := ensureInitialized(dir); err != nil {
		return err
	}

	base, err := validateAddOptions(opts)
	if err != nil {
		return err
	}
	for _, role := range []string{"targets", "snapshot", "timestamp"} {
		if err := ensureKey(dir, role); err != nil {
			return err
		}
	}

	expires, err := currentExpirations()
	if err != nil {
		return err
	}

	store := tuf.FileSystemStore(dir, passphraseFunc())
	if err := store.Clean(); err != nil {
		return fmt.Errorf("clean staged repository: %w", err)
	}

	channels := dedupeChannels(opts.Channels)
	repoPaths := make([]string, 0, len(channels))
	for _, channel := range channels {
		repoPath := path.Join(opts.Name, opts.Platform, channel, base)
		destination := filepath.Join(dir, stagedDir, targetsDir, filepath.FromSlash(repoPath))
		if err := copyFile(opts.Target, destination); err != nil {
			return fmt.Errorf("stage target %q: %w", repoPath, err)
		}
		repoPaths = append(repoPaths, repoPath)
	}

	repo, err := newRepo(store)
	if err != nil {
		return fmt.Errorf("load repository: %w", err)
	}

	custom, err := json.Marshal(struct {
		Version string `json:"version"`
	}{Version: opts.Version})
	if err != nil {
		return fmt.Errorf("marshal target custom metadata: %w", err)
	}

	if err := repo.AddTargetsWithExpires(repoPaths, custom, expires.targets); err != nil {
		return fmt.Errorf("add targets to metadata: %w", err)
	}
	if err := repo.SnapshotWithExpires(expires.snapshot); err != nil {
		return fmt.Errorf("sign snapshot metadata: %w", err)
	}
	if err := repo.TimestampWithExpires(expires.timestamp); err != nil {
		return fmt.Errorf("sign timestamp metadata: %w", err)
	}
	if err := repo.Commit(); err != nil {
		return fmt.Errorf("commit update repository: %w", err)
	}

	return nil
}

// Timestamp refreshes the snapshot (when its signing key is available) and
// timestamp metadata so clients see a freshly signed repository.
func Timestamp(dir string) error {
	if dir == "" {
		return errors.New("update repository path is required")
	}
	if err := ensureInitialized(dir); err != nil {
		return err
	}
	if err := ensureKey(dir, "timestamp"); err != nil {
		return err
	}

	expires, err := currentExpirations()
	if err != nil {
		return err
	}

	store := tuf.FileSystemStore(dir, passphraseFunc())
	if err := store.Clean(); err != nil {
		return fmt.Errorf("clean staged repository: %w", err)
	}
	repo, err := newRepo(store)
	if err != nil {
		return fmt.Errorf("load repository: %w", err)
	}

	snapshotKeyPath := filepath.Join(dir, keysDir, "snapshot.json")
	if _, err := os.Stat(snapshotKeyPath); err == nil {
		if err := repo.SnapshotWithExpires(expires.snapshot); err != nil {
			// A timestamp-only signer may not have the snapshot passphrase.
			// Keep the existing snapshot metadata when its key cannot be
			// decrypted with the configured passphrases.
			if !errors.Is(err, errMissingPassphrase) {
				return fmt.Errorf("sign snapshot metadata: %w", err)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("stat snapshot signing key %q: %w", snapshotKeyPath, err)
	}

	if err := repo.TimestampWithExpires(expires.timestamp); err != nil {
		return fmt.Errorf("sign timestamp metadata: %w", err)
	}
	if err := repo.Commit(); err != nil {
		return fmt.Errorf("commit update repository: %w", err)
	}

	return nil
}

// RootMetadata returns the signed root metadata JSON for dir. It accepts either
// a repository root directory containing repository/root.json (the layout
// created by Init) or a directory containing root.json directly.
func RootMetadata(dir string) ([]byte, error) {
	if dir == "" {
		return nil, errors.New("update repository path is required")
	}

	candidates := []string{
		filepath.Join(dir, repositoryDir, rootMetadataFile),
		filepath.Join(dir, rootMetadataFile),
	}
	if info, err := os.Stat(dir); err == nil && !info.IsDir() {
		candidates = append([]string{dir}, candidates...)
	}

	for _, candidate := range candidates {
		data, err := os.ReadFile(candidate)
		if err == nil {
			if !json.Valid(data) {
				return nil, fmt.Errorf("root metadata %q is not valid JSON", candidate)
			}
			return data, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, fmt.Errorf("read root metadata %q: %w", candidate, err)
		}
	}

	return nil, fmt.Errorf("root metadata not found for path %q: expected repository/root.json or root.json", dir)
}

func newRepo(store tuf.LocalStore) (*tuf.Repo, error) {
	return tuf.NewRepoWithOpts(store, tuf.WithHashAlgorithms("sha256", "sha512"))
}

func ensureInitialized(dir string) error {
	rootPath := filepath.Join(dir, repositoryDir, rootMetadataFile)
	if _, err := os.Stat(rootPath); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("update repository is not initialized at %q: run 'nooctl updates init --path %s' first", dir, dir)
		}
		return fmt.Errorf("stat root metadata %q: %w", rootPath, err)
	}
	return nil
}

func ensureKey(dir, role string) error {
	keyPath := filepath.Join(dir, keysDir, role+".json")
	info, err := os.Stat(keyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return fmt.Errorf("missing %s signing key at %q", role, keyPath)
		}
		return fmt.Errorf("stat %s signing key %q: %w", role, keyPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s signing key %q is a directory", role, keyPath)
	}
	return nil
}

func validateAddOptions(opts AddOptions) (string, error) {
	if opts.Target == "" {
		return "", errors.New("target path is required")
	}
	if err := validateSegment("platform", opts.Platform); err != nil {
		return "", err
	}
	if err := validateTargetName(opts.Name); err != nil {
		return "", err
	}
	if opts.Version == "" {
		return "", errors.New("version is required")
	}
	if len(opts.Channels) == 0 {
		return "", errors.New("at least one target channel is required")
	}
	for _, channel := range opts.Channels {
		if err := validateSegment("target channel", channel); err != nil {
			return "", err
		}
	}

	info, err := os.Stat(opts.Target)
	if err != nil {
		return "", fmt.Errorf("stat target %q: %w", opts.Target, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("target %q is not a regular file", opts.Target)
	}
	base := filepath.Base(opts.Target)
	if err := validateSegment("target file name", base); err != nil {
		return "", err
	}
	return base, nil
}

func validateTargetName(name string) error {
	if name == "" {
		return errors.New("name is required")
	}
	for _, part := range strings.Split(name, "/") {
		if err := validateSegment("name component", part); err != nil {
			return err
		}
	}
	return nil
}

func validateSegment(kind, value string) error {
	if value == "" {
		return fmt.Errorf("%s must not be empty", kind)
	}
	if value == "." || value == ".." {
		return fmt.Errorf("invalid %s %q", kind, value)
	}
	if strings.ContainsAny(value, `/\`) {
		return fmt.Errorf("invalid %s %q: must not contain path separators", kind, value)
	}
	if strings.ContainsRune(value, '\x00') {
		return fmt.Errorf("invalid %s %q: must not contain NUL", kind, value)
	}
	return nil
}

func dedupeChannels(channels []string) []string {
	seen := make(map[string]struct{}, len(channels))
	result := make([]string, 0, len(channels))
	for _, channel := range channels {
		if _, ok := seen[channel]; ok {
			continue
		}
		seen[channel] = struct{}{}
		result = append(result, channel)
	}
	return result
}

func copyFile(src, dst string) error {
	input, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("open source %q: %w", src, err)
	}
	defer input.Close()

	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return fmt.Errorf("create destination directory %q: %w", filepath.Dir(dst), err)
	}
	output, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return fmt.Errorf("create destination %q: %w", dst, err)
	}
	if _, err := io.Copy(output, input); err != nil {
		output.Close()
		return fmt.Errorf("copy %q to %q: %w", src, dst, err)
	}
	if err := output.Close(); err != nil {
		return fmt.Errorf("close destination %q: %w", dst, err)
	}
	return nil
}

type expirations struct {
	root      time.Time
	targets   time.Time
	snapshot  time.Time
	timestamp time.Time
}

func currentExpirations() (expirations, error) {
	now := time.Now().UTC().Round(time.Second)

	root, err := expirationFromEnv(now, "KEY_EXPIRATION_DURATION", now.AddDate(1, 0, 0))
	if err != nil {
		return expirations{}, err
	}
	targets, err := expirationFromEnv(now, "TARGETS_EXPIRATION_DURATION", now.AddDate(1, 0, 0))
	if err != nil {
		return expirations{}, err
	}
	snapshot, err := expirationFromEnv(now, "SNAPSHOT_EXPIRATION_DURATION", now.AddDate(0, 0, 7))
	if err != nil {
		return expirations{}, err
	}
	timestamp, err := expirationFromEnv(now, "TIMESTAMP_EXPIRATION_DURATION", now.AddDate(0, 0, 1))
	if err != nil {
		return expirations{}, err
	}
	return expirations{
		root:      root.UTC().Round(time.Second),
		targets:   targets.UTC().Round(time.Second),
		snapshot:  snapshot.UTC().Round(time.Second),
		timestamp: timestamp.UTC().Round(time.Second),
	}, nil
}

func expirationFromEnv(now time.Time, envName string, fallback time.Time) (time.Time, error) {
	raw := os.Getenv(envName)
	if raw == "" {
		raw = os.Getenv("NOOSPHERE_" + envName)
	}
	if raw == "" {
		return fallback, nil
	}
	duration, err := time.ParseDuration(raw)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse %s=%q: %w", envName, raw, err)
	}
	if duration <= 0 {
		return time.Time{}, fmt.Errorf("%s must be positive, got %q", envName, raw)
	}
	return now.Add(duration), nil
}

func passphraseFunc() util.PassphraseFunc {
	return func(role string, confirm bool, change bool) ([]byte, error) {
		if passphrase := passphraseForRole(role); passphrase != "" {
			return []byte(passphrase), nil
		}
		if confirm || change {
			// No passphrase configured: generate or update an unencrypted key.
			return nil, nil
		}
		roleVar := strings.ToUpper(role)
		return nil, fmt.Errorf(
			"%w for %s keys: set NOOSPHERE_%s_PASSPHRASE or FLEET_%s_PASSPHRASE",
			errMissingPassphrase, role, roleVar, roleVar,
		)
	}
}

func passphraseForRole(role string) string {
	suffix := strings.ToUpper(role) + "_PASSPHRASE"
	if passphrase := os.Getenv("NOOSPHERE_" + suffix); passphrase != "" {
		return passphrase
	}
	return os.Getenv("FLEET_" + suffix)
}
