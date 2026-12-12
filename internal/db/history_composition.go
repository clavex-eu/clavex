package db

import (
	"embed"
	"io/fs"
)

//go:embed publichistory/*.sql public-plan.json
var publicHistory embed.FS

func migrationHistory() (fs.FS, []byte, error) {
	history, err := fs.Sub(publicHistory, "publichistory")
	if err != nil {
		return nil, nil, err
	}
	plan, err := publicHistory.ReadFile("public-plan.json")
	return history, plan, err
}

func reservedMigrationPayload(_ string) ([]byte, error) { return nil, fs.ErrPermission }

func expectedLineage() string { return "public" }
func frozenHistoryFingerprint() string {
	return "76e4315781b343008fbdff3541267430a34eeed97be502b492531f5b8311a307"
}
