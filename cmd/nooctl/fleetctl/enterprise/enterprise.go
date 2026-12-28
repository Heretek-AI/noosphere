// Package enterprise provides the fleetctl commands and flags that replace
// the former proprietary enterprise package.
package enterprise

import (
	"errors"

	"github.com/urfave/cli/v2"
)

// UpdatesCommand returns the command for managing update channels. It is a
// hidden stub in this build.
func UpdatesCommand() *cli.Command {
	return &cli.Command{
		Name:   "updates",
		Usage:  "Manage update channels",
		Hidden: true,
		Action: func(*cli.Context) error {
			return errors.New("updates command is not available in this build")
		},
	}
}

// LocalWixDirFlag returns the flag that points packaging at a local WiX
// directory.
func LocalWixDirFlag(destination *string) cli.Flag {
	return &cli.StringFlag{
		Name:        "local-wix-dir",
		Usage:       "Path to local WiX directory",
		EnvVars:     []string{"FLEETCTL_LOCAL_WIX_DIR"},
		Destination: destination,
	}
}
