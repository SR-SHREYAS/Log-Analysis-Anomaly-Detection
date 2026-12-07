package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"golang.org/x/term"

	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/auth"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/config"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/database"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/repository"
	"github.com/SR-SHREYAS/Log-Analysis-Anomaly-Detection/ingestion-service/internal/service"
)

const usage = "Usage: userctl create --email EMAIL --display-name NAME [--password-stdin]\n"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdin, os.Stdout, os.Stderr, createUser)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, input io.Reader, output, stderr io.Writer,
	create func(context.Context, string, string, string) error) int {
	if len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		fmt.Fprint(output, usage)
		return 0
	}
	if len(args) == 0 || args[0] != "create" {
		fmt.Fprint(stderr, usage)
		return 2
	}
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	email := flags.String("email", "", "")
	name := flags.String("display-name", "", "")
	stdin := flags.Bool("password-stdin", false, "")
	err := flags.Parse(args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(output, usage)
		return 0
	}
	if err != nil || flags.NArg() != 0 || *email == "" || *name == "" {
		fmt.Fprint(stderr, usage)
		return 2
	}

	password, err := readPassword(input, stderr, *stdin)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer clear(password)
	err = create(ctx, *email, string(password), *name)
	switch {
	case err == nil:
		fmt.Fprintln(output, "User created.")
		return 0
	case errors.Is(err, auth.ErrEmailExists):
		fmt.Fprintln(stderr, "Email already exists.")
	case errors.Is(err, auth.ErrValidation):
		fmt.Fprintln(stderr, "Invalid email, display name or password.")
	default:
		fmt.Fprintln(stderr, "Could not provision user. Check Oracle connectivity, migrations and configuration.")
	}
	return 1
}

func readPassword(input io.Reader, stderr io.Writer, stdin bool) ([]byte, error) {
	file, isFile := input.(*os.File)
	isTerminal := isFile && term.IsTerminal(int(file.Fd()))
	if stdin {
		if isTerminal {
			return nil, errors.New("--password-stdin requires redirected input")
		}
		raw, err := io.ReadAll(io.LimitReader(input, auth.MaxPasswordBytes+3))
		if err != nil {
			return nil, errors.New("could not read password from stdin")
		}
		password := raw
		if bytes.HasSuffix(password, []byte("\n")) {
			password = bytes.TrimSuffix(password, []byte("\n"))
			password = bytes.TrimSuffix(password, []byte("\r"))
		}
		if len(password) > auth.MaxPasswordBytes || bytes.ContainsRune(password, '\n') {
			clear(raw)
			return nil, errors.New("stdin must contain one password within the byte limit")
		}
		return password, nil
	}
	if !isTerminal {
		return nil, errors.New("use an interactive terminal or explicitly select --password-stdin")
	}
	fmt.Fprint(stderr, "Password: ")
	password, err := term.ReadPassword(int(file.Fd()))
	fmt.Fprintln(stderr)
	if err != nil {
		return nil, errors.New("could not read password from terminal")
	}
	return password, nil
}

func createUser(ctx context.Context, email, password, name string) error {
	cfg, err := config.LoadAPIOracle()
	if err != nil {
		return err
	}
	concurrency, err := config.LoadProvisioningConcurrency()
	if err != nil {
		return err
	}
	hasher, err := auth.NewPasswordHasher(concurrency)
	if err != nil {
		return err
	}
	db, err := database.NewOraclePool(cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	users := service.NewAuth(repository.NewAuth(db), hasher, cfg.QueryTimeout, 0, 0)
	_, err = users.CreateUser(ctx, email, password, name)
	return err
}
