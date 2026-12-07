package config

import (
	"errors"
	"os"
	"path/filepath"
	"time"
)

type Migration struct {
	Oracle           Oracle
	Directory        string
	LockTimeout      time.Duration
	StatementTimeout time.Duration
}

func LoadMigration() (Migration, error) {
	oracle, err := loadOracle(1, 1)
	if err != nil {
		return Migration{}, err
	}
	directory := filepath.Clean(stringValue("MIGRATIONS_DIR", "../db/migrations"))
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		return Migration{}, errors.New("MIGRATIONS_DIR must be an accessible directory")
	}
	lock, err := durationValue("MIGRATION_LOCK_TIMEOUT", 30*time.Second)
	if err != nil {
		return Migration{}, err
	}
	// Oracle reserves DBMS_LOCK.MAXWAIT (32767) for an indefinite wait.
	if lock > 32766*time.Second {
		return Migration{}, errors.New("MIGRATION_LOCK_TIMEOUT must not exceed 32766s")
	}
	statement, err := durationValue("MIGRATION_STATEMENT_TIMEOUT", 60*time.Second)
	if err != nil {
		return Migration{}, err
	}
	// The driver socket timeout must allow a full lock wait or statement.
	oracle.QueryTimeout = max(oracle.QueryTimeout, lock, statement)
	return Migration{oracle, directory, lock, statement}, nil
}
