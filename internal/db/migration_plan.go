package db

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/golang-migrate/migrate/v4/source"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

//go:embed catalog
var sharedMigrationCatalog embed.FS

// A plan is append-only after publication. Historical hashes identify source
// assets, not proof that an old installation executed each historical file.
type migrationPlan struct {
	Format       int               `json:"format"`
	Lineage      string            `json:"lineage"`
	Baseline     uint              `json:"baseline"`
	History      map[string]string `json:"history"`
	Changes      []schemaChange    `json:"changes"`
	auditBodySHA string
	pqcBodySHA   string
}

type schemaChange struct {
	ID             string   `json:"id"`
	Version        uint     `json:"version"`
	SQL            string   `json:"sql"`
	Source         string   `json:"source"`
	SHA256         string   `json:"sha256"`
	Requires       []string `json:"requires"`
	Preconditions  []string `json:"preconditions"`
	Postconditions []string `json:"postconditions"`
	data           []byte   // test-only in-memory fixtures; never deserialized from a plan
}

func sha(data []byte) string                { sum := sha256.Sum256(data); return hex.EncodeToString(sum[:]) }
func (c schemaChange) contractHash() string { data, _ := json.Marshal(c); return sha(data) }
func (p *migrationPlan) head() uint {
	if len(p.Changes) > 0 {
		return p.Changes[len(p.Changes)-1].Version
	}
	return p.Baseline
}
func (p *migrationPlan) change(version uint) *schemaChange {
	for i := range p.Changes {
		if p.Changes[i].Version == version {
			return &p.Changes[i]
		}
	}
	return nil
}

func (p *migrationPlan) prefixHash(version uint) string {
	prefix := struct {
		Format        int
		Lineage       string
		Baseline      uint
		HistorySHA256 string
		Changes       []schemaChange
	}{p.Format, p.Lineage, p.Baseline, p.historyHash(), []schemaChange{}}
	for _, c := range p.Changes {
		if c.Version <= version {
			prefix.Changes = append(prefix.Changes, c)
		}
	}
	data, _ := json.Marshal(prefix)
	return sha(data)
}

var changeID = regexp.MustCompile(`^(shared|private|adapter)/[a-z][a-z0-9_-]*$`)
var migrationFilename = regexp.MustCompile(`^([0-9]+)_[a-z0-9_]+\.(up|down)\.sql$`)

func loadMigrationPlan(history fs.FS, data []byte) (*migrationPlan, error) {
	var p migrationPlan
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return nil, err
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		return nil, fmt.Errorf("trailing migration plan data")
	}
	if p.Format != 1 || (p.Lineage != "private" && p.Lineage != "public") || p.Baseline != 217 {
		return nil, fmt.Errorf("unsupported migration lineage/format/boundary")
	}
	if p.Lineage != expectedLineage() || p.historyHash() != frozenHistoryFingerprint() {
		return nil, fmt.Errorf("unrecognised frozen lineage fingerprint")
	}
	entries, err := fs.ReadDir(history, ".")
	if err != nil {
		return nil, err
	}
	if len(entries) != len(p.History) {
		return nil, fmt.Errorf("historical migration inventory differs")
	}
	versions := map[uint]map[string]bool{}
	for _, e := range entries {
		match := migrationFilename.FindStringSubmatch(e.Name())
		if e.IsDir() || match == nil {
			return nil, fmt.Errorf("unexpected historical asset %s", e.Name())
		}
		v, err := strconv.ParseUint(match[1], 10, 32)
		if err != nil || v == 0 || uint(v) > p.Baseline {
			return nil, fmt.Errorf("invalid historical version")
		}
		if versions[uint(v)] == nil {
			versions[uint(v)] = map[string]bool{}
		}
		if versions[uint(v)][match[2]] {
			return nil, fmt.Errorf("duplicate historical direction")
		}
		versions[uint(v)][match[2]] = true
		sql, err := fs.ReadFile(history, e.Name())
		if err != nil {
			return nil, err
		}
		if sha(sql) != p.History[e.Name()] {
			return nil, fmt.Errorf("historical checksum mismatch: %s", e.Name())
		}
	}
	for v := uint(1); v <= p.Baseline; v++ {
		if p.Lineage == "public" && v == 170 {
			if len(versions[v]) != 0 {
				return nil, fmt.Errorf("reserved historical migration")
			}
			continue
		}
		if len(versions[v]) != 2 {
			return nil, fmt.Errorf("missing historical pair %d", v)
		}
	}
	for _, probe := range []struct {
		version  string
		function string
		target   *string
	}{
		{"000199_", "identity.record_cross_org_trust_insert", &p.auditBodySHA},
		{"000217_", "identity.guard_pqc_key_format", &p.pqcBodySHA},
	} {
		found := false
		for name := range p.History {
			if strings.HasPrefix(name, probe.version) && strings.HasSuffix(name, ".up.sql") {
				sql, err := fs.ReadFile(history, name)
				if err != nil {
					return nil, err
				}
				pattern := regexp.MustCompile(`(?s)CREATE FUNCTION ` + regexp.QuoteMeta(probe.function) + `\(\).*?AS \$\$(.*?)\$\$;`)
				match := pattern.FindSubmatch(sql)
				if len(match) != 2 {
					return nil, fmt.Errorf("missing frozen function probe: %s", probe.function)
				}
				*probe.target = sha(match[1])
				found = true
			}
		}
		if !found {
			return nil, fmt.Errorf("missing frozen probe migration")
		}
	}
	seen := map[string]bool{}
	reservedDependency := map[string]bool{}
	last := p.Baseline
	for _, c := range p.Changes {
		if !changeID.MatchString(c.ID) || seen[c.ID] || c.Version <= last || c.Version > 2147483647 || (p.Lineage == "public" && strings.HasPrefix(c.ID, "private/")) {
			return nil, fmt.Errorf("invalid/duplicate/out-of-order change %s", c.ID)
		}
		validSource := c.Source == "shared" && strings.HasPrefix(c.ID, "shared/") && strings.HasPrefix(c.SQL, "shared/") || c.Source == "public-adapter" && p.Lineage == "public" && strings.HasPrefix(c.ID, "adapter/") && strings.HasPrefix(c.SQL, "public-adapters/") || c.Source == "private-adapter" && p.Lineage == "private" && strings.HasPrefix(c.ID, "adapter/") && strings.HasPrefix(c.SQL, "private-adapters/") || c.Source == "reserved" && p.Lineage == "private" && strings.HasPrefix(c.ID, "private/") && strings.HasPrefix(c.SQL, "reserved/")
		if !validSource {
			return nil, fmt.Errorf("invalid migration source/eligibility: %s", c.ID)
		}
		if len(c.Preconditions) == 0 || len(c.Postconditions) == 0 {
			return nil, fmt.Errorf("change requires pre/postconditions: %s", c.ID)
		}
		for _, dep := range c.Requires {
			if reservedDependency[dep] && c.Source != "reserved" {
				return nil, fmt.Errorf("transitive reserved prerequisite")
			}
			if !seen[dep] || (strings.HasPrefix(c.ID, "shared/") && strings.HasPrefix(dep, "private/")) {
				return nil, fmt.Errorf("missing or reserved dependency: %s", dep)
			}
		}
		if path.Clean(c.SQL) != c.SQL || strings.HasPrefix(c.SQL, "/") || strings.Contains(c.SQL, "..") || !strings.HasSuffix(c.SQL, ".sql") {
			return nil, fmt.Errorf("invalid catalog path")
		}
		for _, q := range append(append([]string{}, c.Preconditions...), c.Postconditions...) {
			if !strings.HasPrefix(strings.ToUpper(strings.TrimSpace(q)), "SELECT ") || strings.Contains(q, ";") {
				return nil, fmt.Errorf("invalid condition query")
			}
		}
		if _, err := c.payload(); err != nil {
			return nil, err
		}
		seen[c.ID] = true
		reservedDependency[c.ID] = c.Source == "reserved"
		for _, dep := range c.Requires {
			reservedDependency[c.ID] = reservedDependency[c.ID] || reservedDependency[dep]
		}
		last = c.Version
	}
	return &p, nil
}

func (c schemaChange) payload() ([]byte, error) {
	var data []byte
	var err error
	if c.data != nil {
		data = c.data
	} else if c.Source == "reserved" || c.Source == "private-adapter" {
		data, err = reservedMigrationPayload(c.SQL)
	} else {
		data, err = sharedMigrationCatalog.ReadFile("catalog/" + c.SQL)
	}
	if err != nil {
		return nil, err
	}
	if sha(data) != c.SHA256 {
		return nil, fmt.Errorf("catalog checksum mismatch: %s", c.ID)
	}
	// Future payloads are transaction bodies. Transaction control is forbidden;
	// PostgreSQL itself rejects nontransactional operations inside the wrapper.
	if forbiddenMigrationControl(data) {
		return nil, fmt.Errorf("transaction control forbidden in catalog payload: %s", c.ID)
	}
	return data, nil
}

// Reject transaction control outside SQL strings/comments, including procedural
// bodies (which may contain BEGIN/END safely). This is a conservative authoring
// gate; trusted reviewed catalog SQL is not an input from runtime users.
func forbiddenMigrationControl(data []byte) bool {
	var out strings.Builder
	identifier := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '$' || c >= 0x80
	}
	for i := 0; i < len(data); {
		switch {
		case i+1 < len(data) && data[i] == '-' && data[i+1] == '-':
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			out.WriteByte(' ')
		case i+1 < len(data) && data[i] == '/' && data[i+1] == '*':
			i += 2
			depth := 1
			for i < len(data) && depth > 0 {
				if i+1 < len(data) && data[i] == '/' && data[i+1] == '*' {
					depth++
					i += 2
				} else if i+1 < len(data) && data[i] == '*' && data[i+1] == '/' {
					depth--
					i += 2
				} else {
					i++
				}
			}
			if depth != 0 {
				return true
			}
			out.WriteByte(' ')
		case data[i] == '\'' || data[i] == '"':
			quote := data[i]
			escape := quote == '\'' && i > 0 && (data[i-1] == 'E' || data[i-1] == 'e') && (i == 1 || !identifier(data[i-2]))
			i++
			closed := false
			for i < len(data) {
				if escape && data[i] == '\\' {
					i += 2
					continue
				}
				if data[i] == quote {
					if i+1 < len(data) && data[i+1] == quote {
						i += 2
						continue
					}
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return true
			}
			out.WriteByte(' ')
		case data[i] == '$' && (i == 0 || !identifier(data[i-1])):
			end := i + 1
			if end < len(data) && data[end] >= '0' && data[end] <= '9' {
				out.WriteByte(data[i])
				i++
				continue
			}
			for end < len(data) && (data[end] >= 'a' && data[end] <= 'z' || data[end] >= 'A' && data[end] <= 'Z' || data[end] >= '0' && data[end] <= '9' || data[end] == '_') {
				end++
			}
			if end >= len(data) || data[end] != '$' {
				out.WriteByte(data[i])
				i++
				continue
			}
			tag := data[i : end+1]
			offset := bytes.Index(data[end+1:], tag)
			if offset < 0 {
				return true
			}
			i = end + 1 + offset + len(tag)
			out.WriteByte(' ')
		default:
			out.WriteByte(data[i])
			i++
		}
	}
	banned := regexp.MustCompile(`(?i)^\s*(BEGIN|START\s+TRANSACTION|COMMIT|END|ROLLBACK|ABORT|SAVEPOINT|RELEASE|PREPARE\s+TRANSACTION)\b`)
	for _, statement := range strings.Split(out.String(), ";") {
		if banned.MatchString(statement) {
			return true
		}
	}
	return false
}

func quoteSQL(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func (c schemaChange) transactionBody() (string, error) {
	data, err := c.payload()
	if err != nil {
		return "", err
	}
	var s strings.Builder
	for _, q := range c.Preconditions {
		fmt.Fprintf(&s, "DO $clavex_check$ BEGIN IF NOT COALESCE((%s),false) THEN RAISE EXCEPTION 'migration precondition failed'; END IF; END $clavex_check$;\n", q)
	}
	s.Write(data)
	s.WriteString(";\n")
	for _, q := range c.Postconditions {
		fmt.Fprintf(&s, "DO $clavex_check$ BEGIN IF NOT COALESCE((%s),false) THEN RAISE EXCEPTION 'migration postcondition failed'; END IF; END $clavex_check$;\n", q)
	}
	return s.String(), nil
}
func (c schemaChange) wrapped(p *migrationPlan) ([]byte, error) {
	body, err := c.transactionBody()
	if err != nil {
		return nil, err
	}
	receipt := fmt.Sprintf("INSERT INTO public.clavex_schema_changes(logical_id,version,payload_sha256,contract_sha256,body_sha256,plan_sha256) VALUES (%s,%d,%s,%s,%s,%s);\n", quoteSQL(c.ID), c.Version, quoteSQL(c.SHA256), quoteSQL(c.contractHash()), quoteSQL(sha([]byte(body))), quoteSQL(p.prefixHash(c.Version)))
	return []byte("BEGIN;\n" + body + receipt + "COMMIT;\n"), nil
}

type plannedMigrationSource struct {
	source.Driver
	plan     *migrationPlan
	versions []uint
}

func newPlannedSource(history fs.FS, p *migrationPlan) (source.Driver, error) {
	legacy, err := iofs.New(history, ".")
	if err != nil {
		return nil, err
	}
	s := &plannedMigrationSource{Driver: legacy, plan: p}
	for name := range p.History {
		if strings.HasSuffix(name, ".up.sql") {
			m := migrationFilename.FindStringSubmatch(name)
			v, _ := strconv.ParseUint(m[1], 10, 32)
			s.versions = append(s.versions, uint(v))
		}
	}
	for _, c := range p.Changes {
		s.versions = append(s.versions, c.Version)
	}
	sort.Slice(s.versions, func(i, j int) bool { return s.versions[i] < s.versions[j] })
	return s, nil
}
func (s *plannedMigrationSource) Next(v uint) (uint, error) {
	for _, n := range s.versions {
		if n > v {
			return n, nil
		}
	}
	return 0, os.ErrNotExist
}
func (s *plannedMigrationSource) Prev(v uint) (uint, error) {
	for i := len(s.versions) - 1; i >= 0; i-- {
		if s.versions[i] < v {
			return s.versions[i], nil
		}
	}
	return 0, os.ErrNotExist
}
func (s *plannedMigrationSource) ReadUp(v uint) (io.ReadCloser, string, error) {
	if c := s.plan.change(v); c != nil {
		data, err := c.wrapped(s.plan)
		return io.NopCloser(bytes.NewReader(data)), c.ID, err
	}
	return s.Driver.ReadUp(v)
}
func (s *plannedMigrationSource) ReadDown(v uint) (io.ReadCloser, string, error) {
	if v > s.plan.Baseline {
		return nil, "", fmt.Errorf("future migration rollback requires supported snapshot recovery")
	}
	return s.Driver.ReadDown(v)
}

// HistoricalMigration exposes the selected immutable SQL to existing regression
// fixtures without depending on the private source layout.
func HistoricalMigration(name string) ([]byte, error) {
	if path.Base(name) != name {
		return nil, fs.ErrInvalid
	}
	history, _, err := migrationHistory()
	if err != nil {
		return nil, err
	}
	return fs.ReadFile(history, name)
}

// LatestSchemaVersion reports the selected plan's execution head for packaging
// metadata. It neither connects to nor changes a database.
func LatestSchemaVersion() (uint, error) {
	history, data, err := migrationHistory()
	if err != nil {
		return 0, err
	}
	p, err := loadMigrationPlan(history, data)
	if err != nil {
		return 0, err
	}
	return p.head(), nil
}

// MigrationIdentity is operator-readable plan provenance, never key material.
type MigrationIdentity struct {
	Format        int                       `json:"format"`
	Lineage       string                    `json:"lineage"`
	Baseline      uint                      `json:"baseline"`
	Head          uint                      `json:"head"`
	HistorySHA256 string                    `json:"history_sha256"`
	Changes       []MigrationChangeIdentity `json:"changes"`
}
type MigrationChangeIdentity struct {
	ID             string `json:"id"`
	Version        uint   `json:"version"`
	ContractSHA256 string `json:"contract_sha256"`
}

func SelectedMigrationIdentity() (MigrationIdentity, error) {
	history, data, err := migrationHistory()
	if err != nil {
		return MigrationIdentity{}, err
	}
	p, err := loadMigrationPlan(history, data)
	if err != nil {
		return MigrationIdentity{}, err
	}
	out := MigrationIdentity{Format: p.Format, Lineage: p.Lineage, Baseline: p.Baseline, Head: p.head(), HistorySHA256: p.historyHash(), Changes: []MigrationChangeIdentity{}}
	for _, c := range p.Changes {
		out.Changes = append(out.Changes, MigrationChangeIdentity{ID: c.ID, Version: c.Version, ContractSHA256: c.contractHash()})
	}
	return out, nil
}
