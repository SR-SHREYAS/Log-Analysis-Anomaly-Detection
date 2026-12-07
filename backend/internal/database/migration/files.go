package migration

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

var fileName = regexp.MustCompile(`^([0-9]{6})_([a-z][a-z0-9]*(?:_[a-z0-9]+)*)\.sql$`)

type file struct {
	version    int
	name       string
	checksum   string
	statements []statement
}

func discover(dir string) ([]file, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read migration directory: %w", err)
	}
	var files []file
	seen := make(map[int]string)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.EqualFold(filepath.Ext(name), ".sql") {
			continue
		}
		parts := fileName.FindStringSubmatch(name)
		if parts == nil || len(parts[2]) > 100 || !entry.Type().IsRegular() {
			return nil, fmt.Errorf("invalid migration file %q", name)
		}
		version, _ := strconv.Atoi(parts[1])
		if version == 0 {
			return nil, fmt.Errorf("migration file %q must have a positive version", name)
		}
		if previous, found := seen[version]; found {
			return nil, fmt.Errorf("duplicate migration version %06d in %q and %q", version, previous, name)
		}
		seen[version] = name
		content, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("read migration file: %w", err)
		}
		statements, err := parseSQL(string(content))
		if err != nil {
			return nil, fmt.Errorf("migration file %q: %w", name, err)
		}
		sum := sha256.Sum256(content)
		files = append(files, file{version, parts[2], hex.EncodeToString(sum[:]), statements})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].version < files[j].version })
	return files, nil
}
