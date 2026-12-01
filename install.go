package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"
)

func newInstallCommand() *cobra.Command {
	return &cobra.Command{
		Use:   "install DIRECTORY",
		Short: "Copy the running a555mcp binary into an existing directory",
		Args:  cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if args[0] == "" {
				return errors.New("install requires a destination directory")
			}
			if err := installBinary(args[0]); err != nil {
				return fmt.Errorf("install a555mcp: %w", err)
			}
			return nil
		},
	}
}

func installBinary(dir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	source, err := os.Open(executable) //nolint:gosec // G304: path comes from os.Executable, not the CLI.
	if err != nil {
		return err
	}
	defer source.Close()

	temp, err := os.CreateTemp(dir, ".a555mcp-*")
	if err != nil {
		return err
	}
	defer os.Remove(temp.Name())
	defer temp.Close()
	if _, err := io.Copy(temp, source); err != nil {
		return err
	}
	if err := temp.Chmod(0755); err != nil { //nolint:gosec // G302: other containers must be able to execute the copy.
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	// Rename in the destination directory so a failed copy leaves the old binary intact.
	return os.Rename(temp.Name(), filepath.Join(dir, "a555mcp"))
}
