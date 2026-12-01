package main

import (
	"fmt"
	"os"

	"charm.land/log/v2"
	"github.com/spf13/cobra"
)

var (
	// Version information filled at build time.
	buildVersion = "SNAPSHOT"
	buildCommit  = "unknown"
	buildDate    = "1970-01-01"
)

func main() {
	root := &cobra.Command{
		Use:   "a555mcp",
		Short: "A 555 MCP Host",
		Version: fmt.Sprintf("%s version %s (%s) built at %s",
			os.Args[0], buildVersion, buildCommit, buildDate),
	}
	root.SetVersionTemplate("{{.Version}}\n")
	root.AddCommand(
		newTUICommand(),
		newMalloryCommand(),
		newServeCommand(),
		newInspectCommand(),
		newInstallCommand(),
	)

	if err := root.Execute(); err != nil {
		log.Errorf("%v", err)
		os.Exit(1)
	}
}
