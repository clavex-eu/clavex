package merkle

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const integrityBatchLimit = 100

// AuditV2Event is the protected projection of an audit row, using the
// organization captured at admission. Excluded columns are not recoverable
// from this projection or its digest.
type AuditV2Event struct {
	Org          uuid.UUID
	ID           int64
	CreatedAt    time.Time
	EventID      string
	Action       string
	Status       string
	ResourceType *string
	ResourceID   *string
}

func (e AuditV2Event) Digest() []byte {
	out := append([]byte("clavex-audit-event-v2"), e.Org[:]...)
	out = binary.BigEndian.AppendUint64(out, uint64(e.ID))
	out = binary.BigEndian.AppendUint64(out, uint64(e.CreatedAt.UnixMicro()))
	for _, value := range []*string{&e.EventID, &e.Action, &e.Status, e.ResourceType, e.ResourceID} {
		if value == nil {
			out = binary.BigEndian.AppendUint32(out, ^uint32(0))
		} else {
			out = binary.BigEndian.AppendUint32(out, uint32(len(*value)))
			out = append(out, (*value)...)
		}
	}
	sum := sha256.Sum256(out)
	return sum[:]
}

// AuditV2Envelope field order is part of the signed canonical JSON format.
type AuditV2Envelope struct {
	Version         int       `json:"version"`
	Org             uuid.UUID `json:"organization"`
	Lineage         uuid.UUID `json:"lineage"`
	Sequence        int64     `json:"sequence"`
	Predecessor     string    `json:"predecessor"`
	MemberRoot      string    `json:"member_root"`
	Count           int       `json:"member_count"`
	CutoverCount    int       `json:"cutover_member_count"`
	SourceSnapshot  string    `json:"source_snapshot"`
	DrainedSnapshot bool      `json:"snapshot_pending_set_drained"`
	History         string    `json:"historical_coverage"`
	KeyID           string    `json:"key_id"`
	KeyFingerprint  string    `json:"key_sha256"`
}

const unknownAuditV2History = "pre-v2-completeness-unknown"

type AuditV2Member struct {
	ID      int64  `json:"audit_row_id"`
	Digest  []byte `json:"event_digest"`
	Cutover bool   `json:"captured_at_cutover"`
}

type AuditV2Checkpoint struct {
	Envelope  []byte `json:"canonical_envelope"`
	Signature []byte `json:"signature"`
	PublicKey []byte `json:"public_key_der"`
}

func auditV2MemberRoot(members []AuditV2Member) (string, int, error) {
	if len(members) == 0 || len(members) > integrityBatchLimit {
		return "", 0, errors.New("invalid audit membership size")
	}
	var previous int64
	var cutover int
	leaves := make([][]byte, 0, len(members))
	for _, member := range members {
		if member.ID <= previous || len(member.Digest) != sha256.Size {
			return "", 0, errors.New("invalid audit membership order or digest")
		}
		prefix := binary.BigEndian.AppendUint64([]byte("clavex-audit-member-v2"), uint64(member.ID))
		if member.Cutover {
			prefix = append(prefix, 1)
			cutover++
		} else {
			prefix = append(prefix, 0)
		}
		leaves = append(leaves, LeafHash(append(prefix, member.Digest...)))
		previous = member.ID
	}
	return hex.EncodeToString(Root(leaves)), cutover, nil
}

func hexDigest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// AuditV2Trust decides whether a signing fingerprint and KID belonged to the
// specified tenant at an approved historical verification boundary. The
// embedded public key never confers trust by itself.
type AuditV2Trust func(org uuid.UUID, kid, fingerprint string) bool

// VerifyAuditV2Chain verifies a sequence from genesis. A previously retained
// trusted head can detect rollback or truncation before that sequence.
func VerifyAuditV2Chain(org, lineage uuid.UUID, checkpoints []AuditV2Checkpoint, anchoredSequence int64, anchoredHash string, trust AuditV2Trust) error {
	if org == uuid.Nil || lineage == uuid.Nil || trust == nil || len(checkpoints) == 0 ||
		anchoredSequence < 0 || anchoredSequence > int64(len(checkpoints)) || (anchoredSequence == 0) != (anchoredHash == "") {
		return errors.New("invalid audit chain verification inputs")
	}
	predecessor := ""
	for index, cp := range checkpoints {
		e, err := verifyAuditV2Checkpoint(cp, trust)
		if err != nil {
			return err
		}
		if e.Org != org || e.Lineage != lineage || e.Sequence != int64(index)+1 || e.Predecessor != predecessor {
			return errors.New("audit integrity chain is discontinuous")
		}
		predecessor = hexDigest(cp.Envelope)
		if e.Sequence == anchoredSequence && predecessor != anchoredHash {
			return errors.New("audit integrity anchor differs")
		}
	}
	return nil
}

// VerifyAuditV2Membership verifies exact ordered membership of one signed
// batch, then (when supplied) verifies the retained event's protected fields.
func VerifyAuditV2Membership(cp AuditV2Checkpoint, members []AuditV2Member, eventID int64, event *AuditV2Event, trust AuditV2Trust) error {
	e, err := verifyAuditV2Checkpoint(cp, trust)
	if err != nil {
		return err
	}
	root, cutover, err := auditV2MemberRoot(members)
	if err != nil {
		return err
	}
	if len(members) != e.Count || cutover != e.CutoverCount || root != e.MemberRoot {
		return errors.New("audit integrity membership differs")
	}
	for _, m := range members {
		if m.ID == eventID {
			if event != nil && (event.Org != e.Org || event.ID != m.ID || !bytes.Equal(m.Digest, event.Digest())) {
				return errors.New("audit integrity event differs")
			}
			return nil
		}
	}
	return errors.New("event is absent from the signed audit batch")
}

func verifyAuditV2Checkpoint(cp AuditV2Checkpoint, trust AuditV2Trust) (AuditV2Envelope, error) {
	var e AuditV2Envelope
	if err := json.Unmarshal(cp.Envelope, &e); err != nil {
		return e, err
	}
	encoded, err := json.Marshal(e)
	if err != nil {
		return e, err
	}
	root, rootErr := hex.DecodeString(e.MemberRoot)
	if !bytes.Equal(encoded, cp.Envelope) || e.Version != 2 || e.Org == uuid.Nil || e.Lineage == uuid.Nil ||
		e.Sequence < 1 || e.Count < 1 || e.Count > integrityBatchLimit || e.CutoverCount < 0 || e.CutoverCount > e.Count ||
		rootErr != nil || len(root) != sha256.Size || e.SourceSnapshot == "" || e.History != unknownAuditV2History || e.KeyID == "" {
		return e, errors.New("invalid audit integrity envelope")
	}
	if trust == nil || e.KeyFingerprint != hexDigest(cp.PublicKey) || !trust(e.Org, e.KeyID, e.KeyFingerprint) {
		return e, errors.New("untrusted audit signing key")
	}
	key, err := x509.ParsePKIXPublicKey(cp.PublicKey)
	if err != nil {
		return e, err
	}
	rsaKey, ok := key.(*rsa.PublicKey)
	if !ok || rsaKey.N.BitLen() < 2048 {
		return e, errors.New("invalid audit RSA signing key")
	}
	digest := sha256.Sum256(cp.Envelope)
	return e, rsa.VerifyPKCS1v15(rsaKey, crypto.SHA256, digest[:], cp.Signature)
}

// SealIntegrityV2 owns one tenant/lineage until the checkpoint and all member
// acknowledgments commit. Key lookup is bounded and outside the SQL lock.
func (s *Sealer) SealIntegrityV2(ctx context.Context, pool *pgxpool.Pool, org uuid.UUID) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	key, kid, err := s.signingKey(ctx, org)
	if err != nil {
		return false, err
	}
	if key == nil || key.N == nil || key.N.BitLen() < 2048 || kid == "" {
		return false, errors.New("audit RSA signing unavailable")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return false, err
	}
	var sealed bool
	err = pgx.BeginTxFunc(ctx, pool, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "SET LOCAL statement_timeout='5s'; SET LOCAL idle_in_transaction_session_timeout='11s'"); err != nil {
			return err
		}
		e := AuditV2Envelope{
			Version: 2, Org: org, Sequence: 1, History: unknownAuditV2History,
			KeyID: kid, KeyFingerprint: hexDigest(publicKey),
		}
		err := tx.QueryRow(ctx, `SELECT lineage FROM audit.integrity_claim($1) lineage WHERE lineage IS NOT NULL`, org).Scan(&e.Lineage)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		var sequence int64
		var prev []byte
		err = tx.QueryRow(ctx, `SELECT sequence, checkpoint_hash FROM audit.integrity_checkpoints
			WHERE org_id=$1 ORDER BY sequence DESC LIMIT 1`, org).Scan(&sequence, &prev)
		if err == nil {
			e.Sequence, e.Predecessor = sequence+1, hex.EncodeToString(prev)
		} else if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT event_id, digest, captured_at_cutover, pg_current_snapshot()::text
			FROM audit.integrity_members WHERE org_id=$1 AND checkpoint_sequence IS NULL
			ORDER BY event_id LIMIT $2`, org, integrityBatchLimit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		var members []AuditV2Member
		for rows.Next() {
			var m AuditV2Member
			if err := rows.Scan(&m.ID, &m.Digest, &m.Cutover, &e.SourceSnapshot); err != nil {
				return err
			}
			members = append(members, m)
		}
		if err := rows.Err(); err != nil || len(members) == 0 {
			return err
		}
		e.DrainedSnapshot = len(members) <= integrityBatchLimit
		if !e.DrainedSnapshot {
			members = members[:integrityBatchLimit]
		}
		e.Count = len(members)
		e.MemberRoot, e.CutoverCount, err = auditV2MemberRoot(members)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(e)
		if err != nil {
			return err
		}
		digest := sha256.Sum256(payload)
		signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO audit.integrity_checkpoints
			(org_id,sequence,envelope,checkpoint_hash,signature,public_key) VALUES($1,$2,$3,$4,$5,$6)`,
			org, e.Sequence, payload, digest[:], signature, publicKey)
		if err != nil {
			return err
		}
		ids := make([]int64, len(members))
		for pos, m := range members {
			ids[pos] = m.ID
		}
		tag, err := tx.Exec(ctx, `UPDATE audit.integrity_members m
			SET checkpoint_sequence=$2, position=(selection.ordinal-1)::integer
			FROM unnest($3::bigint[]) WITH ORDINALITY AS selection(id,ordinal)
			WHERE m.org_id=$1 AND m.event_id=selection.id AND m.checkpoint_sequence IS NULL`,
			org, e.Sequence, ids)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != int64(len(members)) {
			return fmt.Errorf("audit integrity member count changed during sealing")
		}
		sealed = true
		return nil
	})
	return sealed && err == nil, err
}

func (s *Sealer) runIntegrityCycle(ctx context.Context) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Legacy installations can run without checkpoint access. Preflight
	// column privileges before scheduling V2 work, including under pgx
	// deferred row collection. Never suppress failed queries or active work.
	var readable bool
	err := s.integrityPool.QueryRow(ctx, `SELECT
 has_column_privilege('audit.integrity_chains','org_id','SELECT')
 AND has_column_privilege('audit.integrity_members','org_id','SELECT')
 AND has_column_privilege('audit.integrity_members','event_id','SELECT')
 AND has_column_privilege('audit.integrity_members','checkpoint_sequence','SELECT')`).Scan(&readable)
	if err != nil {
		slog.Warn("audit integrity: capability query failed")
		return
	}
	if !readable {
		var active bool
		if err = s.integrityPool.QueryRow(ctx, `SELECT EXISTS(SELECT FROM identity.organizations WHERE NOT audit.integrity_legacy_expiry_allowed(id))`).Scan(&active); err != nil || active {
			slog.Warn("audit integrity: check V2 sealer grants")
		}
		return
	}
	rows, err := s.integrityPool.Query(ctx, `SELECT c.org_id FROM audit.integrity_chains c
		CROSS JOIN LATERAL (
			SELECT event_id FROM audit.integrity_members WHERE org_id=c.org_id
			AND checkpoint_sequence IS NULL ORDER BY event_id LIMIT 1
		) pending ORDER BY pending.event_id LIMIT 100`)
	if err != nil {
		slog.Warn("audit integrity: pending query failed")
		return
	}
	orgs, err := pgx.CollectRows(rows, pgx.RowTo[uuid.UUID])
	if err != nil {
		slog.Warn("audit integrity: pending query failed")
		return
	}
	var sealed, failed int
	for _, org := range orgs {
		if ctx.Err() != nil {
			break
		}
		ok, err := s.SealIntegrityV2(ctx, s.integrityPool, org)
		if err != nil {
			failed++
		} else if ok {
			sealed++
		}
	}
	if sealed+failed > 0 {
		slog.Info("audit integrity: sealing cycle", "sealed", sealed, "failed", failed)
	}
}

// RecordVerifiedRetention is for the independent verifier only. All three
// pins and the trusted key history must come from outside the restored DB.
func RecordVerifiedRetention(ctx context.Context, verifier *pgxpool.Pool, org, lineage, fence uuid.UUID, head []byte, trust AuditV2Trust) error {
	if len(head) != sha256.Size || fence == uuid.Nil {
		return errors.New("missing external retention pin")
	}
	rows, err := verifier.Query(ctx, "SELECT envelope,signature,public_key FROM audit.integrity_checkpoints WHERE org_id=$1 ORDER BY sequence", org)
	if err != nil {
		return err
	}
	chain, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AuditV2Checkpoint])
	if err != nil {
		return err
	}
	if err = VerifyAuditV2Chain(org, lineage, chain, int64(len(chain)), hex.EncodeToString(head), trust); err != nil {
		return err
	}
	h := sha256.New()
	for _, cp := range chain {
		for _, part := range [][]byte{cp.Envelope, cp.Signature, cp.PublicKey} {
			digest := sha256.Sum256(part)
			h.Write(digest[:])
		}
	}
	_, err = verifier.Exec(ctx, `INSERT INTO audit_integrity_control.verified_heads(org_id,lineage,head,fence,evidence)
 VALUES($1,$2,$3,$4,$5) ON CONFLICT(org_id) DO UPDATE SET lineage=excluded.lineage,head=excluded.head,
 fence=excluded.fence,evidence=excluded.evidence,verified_by=session_user`, org, lineage, head, fence, h.Sum(nil))
	return err
}
