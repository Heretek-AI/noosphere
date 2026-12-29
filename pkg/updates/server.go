package updates

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

const (
	// DefaultAddress is the default address for the update server.
	DefaultAddress = "127.0.0.1:8081"

	shutdownTimeout = 5 * time.Second
)

// RepositoryDir returns the directory to serve for a repository rooted at dir.
// It accepts either a TUF path containing repository/root.json (the layout
// created by Init) or a directory that contains root.json directly.
func RepositoryDir(dir string) (string, error) {
	if dir == "" {
		return "", errors.New("update repository path is required")
	}
	for _, candidate := range []string{filepath.Join(dir, repositoryDir), dir} {
		rootPath := filepath.Join(candidate, rootMetadataFile)
		info, err := os.Stat(rootPath)
		if err == nil {
			if info.IsDir() {
				return "", fmt.Errorf("root metadata path %q is a directory", rootPath)
			}
			return candidate, nil
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return "", fmt.Errorf("stat root metadata %q: %w", rootPath, err)
		}
	}
	return "", fmt.Errorf("update repository not found at %q: expected %s/%s", dir, repositoryDir, rootMetadataFile)
}

// Handler returns an HTTP handler serving the TUF repository in rootDir.
func Handler(rootDir string) http.Handler {
	return http.FileServer(http.Dir(rootDir))
}

// Serve listens on address and serves the TUF repository in rootDir until ctx
// is canceled, then shuts the server down gracefully.
func Serve(ctx context.Context, address, rootDir string) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return fmt.Errorf("listen on %q: %w", address, err)
	}
	return ServeListener(ctx, listener, rootDir)
}

// ServeListener serves the TUF repository in rootDir on listener until ctx is
// canceled, then shuts the server down gracefully.
func ServeListener(ctx context.Context, listener net.Listener, rootDir string) error {
	if ctx == nil {
		ctx = context.Background()
	}
	server := &http.Server{
		Handler:           Handler(rootDir),
		ReadHeaderTimeout: 30 * time.Second,
	}
	errCh := make(chan error, 1)
	go func() {
		errCh <- server.Serve(listener)
	}()

	select {
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("serve update repository: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			return fmt.Errorf("shut down update server: %w", err)
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve update repository: %w", err)
		}
		return nil
	}
}
