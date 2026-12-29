// Package enterprise provides the fleetctl commands and flags that replace
// the former proprietary enterprise package.
package enterprise

import (
	"github.com/urfave/cli/v2"
)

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
