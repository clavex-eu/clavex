package db

import (
	"context"
	"encoding/json"
	"io"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestFrozenMigrationPlan(t *testing.T) {
	history, data, err := migrationHistory()
	require.NoError(t, err)
	p, err := loadMigrationPlan(history, data)
	require.NoError(t, err)
	require.GreaterOrEqual(t, p.head(), uint(217))
	expected := 434
	if p.Lineage == "public" {
		expected = 432
	}
	require.Len(t, p.History, expected)
	src, err := newPlannedSource(history, p)
	require.NoError(t, err)
	defer src.Close()
	v, err := src.First()
	require.NoError(t, err)
	require.Equal(t, uint(1), v)
	previous := uint(0)
	count := 0
	for {
		require.Greater(t, v, previous)
		r, _, err := src.ReadUp(v)
		require.NoError(t, err)
		sql, err := io.ReadAll(r)
		require.NoError(t, err)
		require.NotEmpty(t, sql)
		require.NoError(t, r.Close())
		count++
		previous = v
		v, err = src.Next(v)
		if err != nil {
			require.ErrorIs(t, err, fs.ErrNotExist)
			break
		}
	}
	require.Equal(t, expected/2+len(p.Changes), count)
}

func TestHistoricalMutationRefused(t *testing.T) {
	history, data, err := migrationHistory()
	require.NoError(t, err)
	copy := fstest.MapFS{}
	require.NoError(t, fs.WalkDir(history, ".", func(name string, e fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if e.IsDir() {
			return nil
		}
		b, err := fs.ReadFile(history, name)
		copy[name] = &fstest.MapFile{Data: b}
		return err
	}))
	copy["000001_initial_schema.up.sql"].Data = append(copy["000001_initial_schema.up.sql"].Data, []byte("\n-- changed")...)
	_, err = loadMigrationPlan(copy, data)
	require.ErrorContains(t, err, "checksum mismatch")
}

func TestMigrationPlanRejectsUnknownData(t *testing.T) {
	history, data, err := migrationHistory()
	require.NoError(t, err)
	var object map[string]any
	require.NoError(t, json.Unmarshal(data, &object))
	object["unknown_policy"] = true
	bad, err := json.Marshal(object)
	require.NoError(t, err)
	_, err = loadMigrationPlan(history, bad)
	require.Error(t, err)
	_, err = loadMigrationPlan(history, append(data, []byte("{}")...))
	require.Error(t, err)
}

func TestCatalogTransactionControl(t *testing.T) {
	for _, q := range []string{"COMMIT;", "-- comment\nBEGIN;", "SELECT 1; ROLLBACK;", "START TRANSACTION;", "PREPARE TRANSACTION 'x';", "SELECT 'safe'; END;"} {
		require.True(t, forbiddenMigrationControl([]byte(q)), q)
	}
	for _, q := range []string{"SELECT 'COMMIT';", "DO $$ BEGIN PERFORM 1; END $$;", "-- BEGIN;\nSELECT 1;", "CREATE FUNCTION f() RETURNS void LANGUAGE plpgsql AS $f$ BEGIN RETURN; END $f$;"} {
		require.False(t, forbiddenMigrationControl([]byte(q)), q)
	}
}

func TestPublicHistoricalReservedExclusion(t *testing.T) {
	history, data, err := migrationHistory()
	require.NoError(t, err)
	p, err := loadMigrationPlan(history, data)
	require.NoError(t, err)
	if p.Lineage == "public" {
		for name := range p.History {
			require.False(t, strings.HasPrefix(name, "000170_"))
		}
	}
}

func TestTransactionalCatalogRejectsLexicalBypasses(t *testing.T) {
	for _, q := range []string{
		"SELECT 1; /* outer /* nested */ still a comment */ COMMIT;",
		"SELECT foo$tag$; COMMIT; SELECT '$tag$';",
		`SELECT '\'; COMMIT;`,
		"SELECT 1; START /* comment */ TRANSACTION;",
		"SELECT 1; /* unfinished",
		"DO $tag$ BEGIN;",
	} {
		require.True(t, forbiddenMigrationControl([]byte(q)), q)
	}
	for _, q := range []string{
		"SELECT 1; /* outer /* nested */ COMMIT; */ SELECT 2;",
		`SELECT E'escaped\\quote';`,
		`CREATE TABLE "COMMIT"(id int);`,
	} {
		require.False(t, forbiddenMigrationControl([]byte(q)), q)
	}
}

// Numeric gaps are legitimate mappings, not admitted execution positions.
func TestUnmappedFuturePositionRefusedBeforeSchemaInspection(t *testing.T) {
	p := &migrationPlan{Baseline: 217, Changes: []schemaChange{{Version: 219}}}
	err := verifySchemaProfile(context.Background(), nil, p, 218)
	require.ErrorContains(t, err, "unknown planned schema position")
}
