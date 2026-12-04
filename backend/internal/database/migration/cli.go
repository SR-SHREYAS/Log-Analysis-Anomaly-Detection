package migration

import (
	"context"
	"fmt"
	"io"
)

const usage = `Usage: migrate {up|status|validate|version}
  up         Validate and apply all pending migrations
  status     Show applied, pending, failed and interrupted migrations
  validate   Check migration files, history and any pending legacy baseline
  version    Show the latest applied version or "uninitialized"
  --help     Show this help
`

func CLI(ctx context.Context, args []string, out, stderr io.Writer) int {
	return cli(ctx, args, out, stderr, run)
}

func cli(ctx context.Context, args []string, out, stderr io.Writer,
	execute func(context.Context, string, io.Writer) error) int {
	if len(args) == 1 {
		switch args[0] {
		case "help", "--help", "-h":
			fmt.Fprint(out, usage)
			return 0
		case "up", "status", "validate", "version":
			if err := execute(ctx, args[0], out); err != nil {
				fmt.Fprintf(stderr, "migrate %s: %s\n", args[0], err)
				return 1
			}
			return 0
		}
	}
	fmt.Fprint(stderr, usage)
	return 2
}
