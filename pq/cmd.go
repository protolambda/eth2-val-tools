package pq

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
)

func checkErrFor(cmd *cobra.Command) func(err error, msg string) {
	return func(err error, msg string) {
		if err != nil {
			if msg != "" {
				err = fmt.Errorf("%s: %v", msg, err)
			}
			cmd.PrintErrln(err)
			os.Exit(1)
		}
	}
}
