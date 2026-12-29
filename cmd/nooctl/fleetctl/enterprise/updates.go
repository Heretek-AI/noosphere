package enterprise

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Heretek-AI/noosphere/pkg/updates"
	"github.com/urfave/cli/v2"
)

// UpdatesCommand returns the command for managing self-hosted TUF update
// repositories.
func UpdatesCommand() *cli.Command {
	return &cli.Command{
		Name:  "updates",
		Usage: "Manage update channels",
		Subcommands: []*cli.Command{
			updatesInitCommand(),
			updatesAddCommand(),
			updatesRootsCommand(),
			updatesTimestampCommand(),
			updatesServeCommand(),
		},
	}
}

func updatesPathFlag() cli.Flag {
	return &cli.StringFlag{
		Name:    "path",
		Aliases: []string{"p"},
		Usage:   "Path to the update repository",
		Value:   ".",
	}
}

func updatesInitCommand() *cli.Command {
	return &cli.Command{
		Name:  "init",
		Usage: "Initialize a new TUF update repository",
		Flags: []cli.Flag{
			updatesPathFlag(),
		},
		Action: func(c *cli.Context) error {
			return updates.Init(c.String("path"))
		},
	}
}

func updatesAddCommand() *cli.Command {
	return &cli.Command{
		Name:  "add",
		Usage: "Add a target to update channels",
		Flags: []cli.Flag{
			updatesPathFlag(),
			&cli.StringFlag{
				Name:     "target",
				Usage:    "Path to the target file to add",
				Required: true,
			},
			&cli.StringFlag{
				Name:     "platform",
				Usage:    "Target platform (for example linux, macos, windows)",
				Required: true,
			},
			&cli.StringFlag{
				Name:     "name",
				Usage:    "Target name (for example orbit or osqueryd)",
				Required: true,
			},
			&cli.StringFlag{
				Name:     "version",
				Usage:    "Target version",
				Required: true,
			},
			&cli.StringSliceFlag{
				Name:     "target-channel",
				Aliases:  []string{"t"},
				Usage:    "Target channel to publish to (may be specified multiple times)",
				Required: true,
			},
		},
		Action: func(c *cli.Context) error {
			channels := c.StringSlice("target-channel")
			if len(channels) == 0 {
				return fmt.Errorf("at least one --target-channel (-t) is required")
			}
			return updates.AddTarget(c.String("path"), updates.AddOptions{
				Target:   c.String("target"),
				Platform: c.String("platform"),
				Name:     c.String("name"),
				Version:  c.String("version"),
				Channels: channels,
			})
		},
	}
}

func updatesRootsCommand() *cli.Command {
	return &cli.Command{
		Name:  "roots",
		Usage: "Print the root metadata JSON for --update-roots",
		Flags: []cli.Flag{
			updatesPathFlag(),
		},
		Action: func(c *cli.Context) error {
			root, err := updates.RootMetadata(c.String("path"))
			if err != nil {
				return err
			}
			_, err = fmt.Fprintf(c.App.Writer, "%s\n", bytes.TrimSpace(root))
			return err
		},
	}
}

func updatesTimestampCommand() *cli.Command {
	return &cli.Command{
		Name:  "timestamp",
		Usage: "Re-sign timestamp and snapshot metadata",
		Flags: []cli.Flag{
			updatesPathFlag(),
		},
		Action: func(c *cli.Context) error {
			return updates.Timestamp(c.String("path"))
		},
	}
}

func updatesServeCommand() *cli.Command {
	return &cli.Command{
		Name:  "serve",
		Usage: "Serve the update repository over HTTP",
		Flags: []cli.Flag{
			updatesPathFlag(),
			&cli.StringFlag{
				Name:  "address",
				Usage: "Address to listen on (for example 127.0.0.1:8081)",
			},
			&cli.IntFlag{
				Name:  "port",
				Usage: "Port to listen on (overrides the port in --address)",
			},
		},
		Action: func(c *cli.Context) error {
			repositoryDir, err := updates.RepositoryDir(c.String("path"))
			if err != nil {
				return err
			}
			address, err := resolveListenAddress(c.String("address"), c.Int("port"), c.IsSet("port"))
			if err != nil {
				return err
			}
			listener, err := net.Listen("tcp", address)
			if err != nil {
				return fmt.Errorf("listen on %q: %w", address, err)
			}
			if _, err := fmt.Fprintf(c.App.Writer, "Serving %s at http://%s\n", repositoryDir, listener.Addr()); err != nil {
				listener.Close()
				return err
			}
			ctx, stop := signal.NotifyContext(c.Context, os.Interrupt, syscall.SIGTERM)
			defer stop()
			return updates.ServeListener(ctx, listener, repositoryDir)
		},
	}
}

func resolveListenAddress(address string, port int, portSet bool) (string, error) {
	if portSet && (port < 0 || port > 65535) {
		return "", fmt.Errorf("invalid port %d", port)
	}
	if address == "" {
		if portSet {
			return net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), nil
		}
		return updates.DefaultAddress, nil
	}
	if !portSet {
		if _, _, err := net.SplitHostPort(address); err != nil && !strings.Contains(address, ":") {
			return net.JoinHostPort(address, "8081"), nil
		}
		return address, nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		if !strings.Contains(address, ":") {
			return net.JoinHostPort(address, strconv.Itoa(port)), nil
		}
		return "", fmt.Errorf("parse listen address %q: %w", address, err)
	}
	return net.JoinHostPort(host, strconv.Itoa(port)), nil
}
