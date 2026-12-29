package enterprise

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/orbit/pkg/update"
	"github.com/Heretek-AI/noosphere/orbit/pkg/update/filestore"
	"github.com/Heretek-AI/noosphere/pkg/updates"
	"github.com/stretchr/testify/require"
	"github.com/urfave/cli/v2"
)

func clearUpdatePassphraseEnv(t *testing.T) {
	t.Helper()
	for _, role := range []string{"ROOT", "TARGETS", "SNAPSHOT", "TIMESTAMP"} {
		t.Setenv("NOOSPHERE_"+role+"_PASSPHRASE", "")
		t.Setenv("FLEET_"+role+"_PASSPHRASE", "")
	}
}

func runUpdatesCLI(t *testing.T, args ...string) (stdout, stderr string, err error) {
	t.Helper()
	var outBuf, errBuf bytes.Buffer
	app := cli.NewApp()
	app.Writer = &outBuf
	app.ErrWriter = &errBuf
	app.DisableSliceFlagSeparator = true
	app.ExitErrHandler = func(*cli.Context, error) {}
	app.Commands = []*cli.Command{UpdatesCommand()}
	err = app.Run(append([]string{"nooctl"}, args...))
	return outBuf.String(), errBuf.String(), err
}

func TestUpdatesInitAddRootsAndClientDownload(t *testing.T) {
	clearUpdatePassphraseEnv(t)
	for _, role := range []string{"ROOT", "TARGETS", "SNAPSHOT", "TIMESTAMP"} {
		t.Setenv("NOOSPHERE_"+role+"_PASSPHRASE", "test-passphrase")
	}

	repoDir := filepath.Join(t.TempDir(), "tuf")
	stdout, stderr, err := runUpdatesCLI(t, "updates", "init", "--path", repoDir)
	require.NoError(t, err)
	require.Empty(t, stdout)
	require.Empty(t, stderr)

	for _, rel := range []string{
		filepath.Join("repository", "root.json"),
		filepath.Join("repository", "targets.json"),
		filepath.Join("repository", "snapshot.json"),
		filepath.Join("repository", "timestamp.json"),
		filepath.Join("keys", "root.json"),
		filepath.Join("keys", "targets.json"),
		filepath.Join("keys", "snapshot.json"),
		filepath.Join("keys", "timestamp.json"),
	} {
		_, err := os.Stat(filepath.Join(repoDir, rel))
		require.NoError(t, err, "expected %s to exist", rel)
	}

	// The legacy FLEET_* environment names must remain compatible with data
	// initialized using the canonical NOOSPHERE_* names.
	for _, role := range []string{"ROOT", "TARGETS", "SNAPSHOT", "TIMESTAMP"} {
		t.Setenv("NOOSPHERE_"+role+"_PASSPHRASE", "")
		t.Setenv("FLEET_"+role+"_PASSPHRASE", "test-passphrase")
	}

	rootsOut, stderr, err := runUpdatesCLI(t, "updates", "roots", "--path", repoDir)
	require.NoError(t, err)
	require.Empty(t, stderr)
	require.True(t, json.Valid([]byte(rootsOut)))
	var rootsDoc struct {
		Signed struct {
			Type    string `json:"_type"`
			Version int64  `json:"version"`
		} `json:"signed"`
	}
	require.NoError(t, json.Unmarshal([]byte(rootsOut), &rootsDoc))
	require.Equal(t, "root", rootsDoc.Signed.Type)
	require.Equal(t, int64(1), rootsDoc.Signed.Version)

	// roots also accepts the repository directory directly.
	directRootsOut, _, err := runUpdatesCLI(t, "updates", "roots", "--path", filepath.Join(repoDir, "repository"))
	require.NoError(t, err)
	require.Equal(t, rootsOut, directRootsOut)

	targetDir := t.TempDir()
	targetPath := filepath.Join(targetDir, "osqueryd")
	targetBytes := []byte("#!/bin/sh\necho osqueryd\n")
	require.NoError(t, os.WriteFile(targetPath, targetBytes, 0o755))

	stdout, stderr, err = runUpdatesCLI(t, "updates", "add",
		"--path", repoDir,
		"--target", targetPath,
		"--platform", "linux",
		"--name", "osqueryd",
		"--version", "5.24.1",
		"-t", "stable",
		"-t", "5.24",
	)
	require.NoError(t, err)
	require.Empty(t, stdout)
	require.Empty(t, stderr)

	// The input target is copied, not moved or modified.
	gotTarget, err := os.ReadFile(targetPath)
	require.NoError(t, err)
	require.Equal(t, targetBytes, gotTarget)

	for _, channel := range []string{"stable", "5.24"} {
		repoTarget := filepath.Join(repoDir, "repository", "targets", "osqueryd", "linux", channel, "osqueryd")
		got, err := os.ReadFile(repoTarget)
		require.NoError(t, err)
		require.Equal(t, targetBytes, got)
	}

	targetsMeta := readTargetsMetadata(t, filepath.Join(repoDir, "repository", "targets.json"))
	for _, channel := range []string{"stable", "5.24"} {
		repoPath := "osqueryd/linux/" + channel + "/osqueryd"
		target, ok := targetsMeta[repoPath]
		require.True(t, ok, "expected %s in targets metadata", repoPath)
		require.Equal(t, "5.24.1", target.Custom.Version)
		require.NotEmpty(t, target.Hashes["sha256"])
		require.NotEmpty(t, target.Hashes["sha512"])
	}

	// Verify a second add preserves previously published targets.
	secondTargetPath := filepath.Join(targetDir, "orbit.exe")
	secondBytes := []byte("orbit bytes")
	require.NoError(t, os.WriteFile(secondTargetPath, secondBytes, 0o755))
	_, _, err = runUpdatesCLI(t, "updates", "add",
		"--path", repoDir,
		"--target", secondTargetPath,
		"--platform", "windows",
		"--name", "orbit",
		"--version", "1.0.0",
		"-t", "stable",
	)
	require.NoError(t, err)
	targetsMeta = readTargetsMetadata(t, filepath.Join(repoDir, "repository", "targets.json"))
	require.Len(t, targetsMeta, 3)

	// Verify the repository with the real Go TUF client used by the agent,
	// served over HTTP with the package's handler.
	repoRoot, err := updates.RepositoryDir(repoDir)
	require.NoError(t, err)
	server := httptest.NewServer(updates.Handler(repoRoot))
	t.Cleanup(server.Close)

	clientDir := t.TempDir()
	localStore, err := filestore.New(filepath.Join(clientDir, update.MetadataFileName))
	require.NoError(t, err)
	updater, err := update.NewUpdater(update.Options{
		RootDirectory: clientDir,
		ServerURL:     server.URL,
		RootKeys:      rootsOut,
		LocalStore:    localStore,
		Targets: update.Targets{
			"osqueryd": {
				Platform:   "linux",
				Channel:    "stable",
				TargetFile: "osqueryd",
				CustomCheckExec: func(string) error {
					return nil
				},
			},
		},
	})
	require.NoError(t, err)
	require.NoError(t, updater.UpdateMetadata())

	meta, err := updater.Lookup("osqueryd")
	require.NoError(t, err)
	require.NotNil(t, meta.Custom)
	var custom struct {
		Version string `json:"version"`
	}
	require.NoError(t, json.Unmarshal(*meta.Custom, &custom))
	require.Equal(t, "5.24.1", custom.Version)

	localTarget, err := updater.Get("osqueryd")
	require.NoError(t, err)
	downloaded, err := os.ReadFile(localTarget.ExecPath)
	require.NoError(t, err)
	require.Equal(t, targetBytes, downloaded)

	// Timestamp refreshes snapshot and timestamp metadata.
	snapshotBefore := metadataVersion(t, filepath.Join(repoDir, "repository", "snapshot.json"))
	timestampBefore := metadataVersion(t, filepath.Join(repoDir, "repository", "timestamp.json"))
	_, _, err = runUpdatesCLI(t, "updates", "timestamp", "--path", repoDir)
	require.NoError(t, err)
	require.Equal(t, snapshotBefore+1, metadataVersion(t, filepath.Join(repoDir, "repository", "snapshot.json")))
	require.Equal(t, timestampBefore+1, metadataVersion(t, filepath.Join(repoDir, "repository", "timestamp.json")))
}

func TestUpdatesAddErrorsWithoutInit(t *testing.T) {
	clearUpdatePassphraseEnv(t)

	repoDir := filepath.Join(t.TempDir(), "missing-repo")
	targetPath := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(targetPath, []byte("data"), 0o600))

	_, _, err := runUpdatesCLI(t, "updates", "add",
		"--path", repoDir,
		"--target", targetPath,
		"--platform", "linux",
		"--name", "osqueryd",
		"--version", "1.0.0",
		"-t", "stable",
	)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not initialized")

	_, _, err = runUpdatesCLI(t, "updates", "add",
		"--path", repoDir,
		"--target", targetPath,
		"--platform", "linux",
		"--name", "osqueryd",
		"--version", "1.0.0",
	)
	require.Error(t, err)
}

func TestUpdatesRootsErrorsForWrongPath(t *testing.T) {
	clearUpdatePassphraseEnv(t)

	_, _, err := runUpdatesCLI(t, "updates", "roots", "--path", filepath.Join(t.TempDir(), "nope"))
	require.Error(t, err)
	require.Contains(t, err.Error(), "root metadata not found")

	stdout, _, err := runUpdatesCLI(t, "updates", "roots", "--path", filepath.Join(t.TempDir(), "nope"))
	require.Error(t, err)
	require.Empty(t, stdout)
}

func TestUpdatesServeListener(t *testing.T) {
	clearUpdatePassphraseEnv(t)

	repoDir := filepath.Join(t.TempDir(), "tuf")
	require.NoError(t, updates.Init(repoDir))
	repoRoot, err := updates.RepositoryDir(repoDir)
	require.NoError(t, err)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- updates.ServeListener(ctx, listener, repoRoot)
	}()

	rootURL := "http://" + listener.Addr().String() + "/root.json"
	resp, err := http.Get(rootURL)
	require.NoError(t, err)
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	expectedRoot, err := os.ReadFile(filepath.Join(repoRoot, "root.json"))
	require.NoError(t, err)
	require.Equal(t, expectedRoot, body)

	cancel()
	select {
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not shut down gracefully")
	}
}

func TestResolveListenAddress(t *testing.T) {
	addr, err := resolveListenAddress("", 0, false)
	require.NoError(t, err)
	require.Equal(t, updates.DefaultAddress, addr)

	addr, err = resolveListenAddress("", 9123, true)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:9123", addr)

	addr, err = resolveListenAddress("0.0.0.0:8080", 0, true)
	require.NoError(t, err)
	require.Equal(t, "0.0.0.0:0", addr)

	addr, err = resolveListenAddress("127.0.0.1", 9123, true)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:9123", addr)

	addr, err = resolveListenAddress("127.0.0.1:0", 0, false)
	require.NoError(t, err)
	require.Equal(t, "127.0.0.1:0", addr)

	_, err = resolveListenAddress("", -1, true)
	require.Error(t, err)
}

type targetMetadata struct {
	Hashes map[string]string `json:"hashes"`
	Custom struct {
		Version string `json:"version"`
	} `json:"custom"`
}

func readTargetsMetadata(t *testing.T, path string) map[string]targetMetadata {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Signed struct {
			Targets map[string]targetMetadata `json:"targets"`
		} `json:"signed"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc.Signed.Targets
}

func metadataVersion(t *testing.T, path string) int64 {
	t.Helper()
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	var doc struct {
		Signed struct {
			Version int64 `json:"version"`
		} `json:"signed"`
	}
	require.NoError(t, json.Unmarshal(data, &doc))
	return doc.Signed.Version
}

func TestUpdatesAddRejectsPathTraversal(t *testing.T) {
	clearUpdatePassphraseEnv(t)

	repoDir := filepath.Join(t.TempDir(), "tuf")
	require.NoError(t, updates.Init(repoDir))
	targetPath := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.WriteFile(targetPath, []byte("data"), 0o600))

	err := updates.AddTarget(repoDir, updates.AddOptions{
		Target:   targetPath,
		Platform: "linux",
		Name:     "osqueryd",
		Version:  "1.0.0",
		Channels: []string{"../escape"},
	})
	require.Error(t, err)

	err = updates.AddTarget(repoDir, updates.AddOptions{
		Target:   targetPath,
		Platform: "linux",
		Name:     "../osqueryd",
		Version:  "1.0.0",
		Channels: []string{"stable"},
	})
	require.Error(t, err)
	require.True(t, strings.Contains(err.Error(), "invalid") || strings.Contains(err.Error(), "must not be empty"))
}
