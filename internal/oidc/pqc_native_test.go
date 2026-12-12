package oidc

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"

	clavexcrypto "github.com/clavex-eu/clavex/internal/crypto"
	"github.com/clavex-eu/clavex/internal/db"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"
)

func TestNativePQCRFC9964(t *testing.T) {
	raw, err := os.ReadFile("testdata/rfc9964-mldsa65-public.json")
	require.NoError(t, err)
	var v struct {
		JWK           struct{ KID, Pub string }
		RawToBeSigned string `json:"raw_to_be_signed"`
		RawSignature  string `json:"raw_signature"`
	}
	require.NoError(t, json.Unmarshal(raw, &v))
	pubBytes, err := base64.RawURLEncoding.DecodeString(v.JWK.Pub)
	require.NoError(t, err)
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), pubBytes)
	require.NoError(t, err)
	msg, err := hex.DecodeString(v.RawToBeSigned)
	require.NoError(t, err)
	sig, err := hex.DecodeString(v.RawSignature)
	require.NoError(t, err)
	require.NoError(t, mldsa.Verify(pub, msg, sig, &mldsa.Options{}))
	require.Equal(t, v.JWK.KID, computePQCKID(pub))
	require.Error(t, mldsa.Verify(pub, msg, sig, &mldsa.Options{Context: "JOSE"}))
	for _, bad := range [][]byte{sig[:len(sig)-1], append(bytes.Clone(sig), 0), {}} {
		require.Error(t, mldsa.Verify(pub, msg, bad, &mldsa.Options{}))
	}
	for _, bad := range [][]byte{pubBytes[:len(pubBytes)-1], append(bytes.Clone(pubBytes), 0), {}} {
		_, err = mldsa.NewPublicKey(mldsa.MLDSA65(), bad)
		require.Error(t, err)
	}
	enc := clavexcrypto.NewEncryptorFromKey(testKEK())
	s := &PQCSigner{enc: enc}
	p, k, kid, cipher, err := s.generateAndEncrypt()
	require.NoError(t, err)
	seed, err := enc.DecryptBytes(cipher)
	require.NoError(t, err)
	require.Len(t, seed, 32)
	require.NotEqual(t, seed, cipher)
	defer clear(seed)
	row := &repository.PQCSigningKeyRow{KID: kid, Algorithm: PQCJWAAlgorithm, PQCAlgorithm: PQCAlgorithmMLDSA65, KeyUse: "sig", KeyFormat: nativePQCFormat, KeyEnc: cipher, PQCPublicKey: p.Bytes()}
	restored, rp, err := decryptPQCRow(enc, row)
	require.NoError(t, err)
	require.True(t, k.Equal(restored))
	require.True(t, p.Equal(rp))
	s.priv = k
	s.pub = p
	s.kid = kid
	s.jwkObj = buildPQCJWKObject(p, kid)
	a, err := s.Sign(context.Background(), msg)
	require.NoError(t, err)
	b, err := s.Sign(context.Background(), msg)
	require.NoError(t, err)
	require.NotEqual(t, a, b, "hedged signing must use fresh randomness")
	require.True(t, s.Verify(msg, a))
	require.True(t, s.Verify(msg, b))
	var jwk map[string]string
	require.NoError(t, json.Unmarshal(s.JWKObject(), &jwk))
	require.Equal(t, "AKP", jwk["kty"])
	require.Equal(t, "ML-DSA-65", jwk["alg"])
	require.NotContains(t, jwk, "priv")
	tests := []struct {
		name   string
		mutate func(*repository.PQCSigningKeyRow)
	}{
		{"unknown format", func(r *repository.PQCSigningKeyRow) { r.KeyFormat = "unknown" }},
		{"legacy metadata", func(r *repository.PQCSigningKeyRow) { r.Algorithm = "CV-ML-DSA-65" }},
		{"wrong family", func(r *repository.PQCSigningKeyRow) { r.PQCAlgorithm = "ml-dsa-44" }},
		{"wrong purpose", func(r *repository.PQCSigningKeyRow) { r.KeyUse = "enc" }},
		{"cached key", func(r *repository.PQCSigningKeyRow) { r.PQCPublicKey = []byte{1} }},
		{"kid", func(r *repository.PQCSigningKeyRow) { r.KID = "wrong" }},
		{"cipher auth", func(r *repository.PQCSigningKeyRow) { r.KeyEnc = bytes.Clone(r.KeyEnc); r.KeyEnc[15] ^= 1 }},
		{"expanded native", func(r *repository.PQCSigningKeyRow) {
			r.KeyEnc, err = enc.EncryptBytes(make([]byte, 4032))
			require.NoError(t, err)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			copy := *row
			tt.mutate(&copy)
			_, _, err := decryptPQCRow(enc, &copy)
			require.Error(t, err)
		})
	}
}

// A fresh database per upgrade fixture avoids altering a shared test authority.
func pqcUpgradePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("disposable PostgreSQL required")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, dsn)
	require.NoError(t, err)
	name := "pqc_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	quoted := pgx.Identifier{name}.Sanitize()
	_, err = admin.Exec(ctx, "CREATE DATABASE "+quoted)
	require.NoError(t, err)
	cfg, err := pgxpool.ParseConfig(dsn)
	require.NoError(t, err)
	cfg.ConnConfig.Database = name
	cfg.AfterConnect = func(ctx context.Context, c *pgx.Conn) error {
		_, err := c.Exec(ctx, "SET search_path=identity,sessions,audit,public")
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	t.Cleanup(func() { pool.Close(); _, _ = admin.Exec(ctx, "DROP DATABASE "+quoted+" WITH (FORCE)"); admin.Close() })
	require.NoError(t, db.MigrateTo(pool, 216))
	return pool
}

func TestNativePQCUpgrade(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, historical := range []bool{false, true} {
			t.Run(strings.Join([]string{map[bool]string{true: "enabled", false: "disabled"}[enabled], map[bool]string{true: "legacy", false: "fresh"}[historical]}, "/"), func(t *testing.T) {
				pool := pqcUpgradePool(t)
				ctx := context.Background()
				org := newTestOrg(t, ctx, pool)
				enc := clavexcrypto.NewEncryptorFromKey(testKEK())
				kek := testKEK()
				encoded := base64.RawURLEncoding.EncodeToString(kek[:])
				repo := repository.NewSigningKeyRepository(pool)
				// Ordinary classical key bytes must survive byte-for-byte, including status.
				classical := []byte("unrelated classical encrypted custody fixture")

				_, err := pool.Exec(ctx, `INSERT INTO signing_keys(kid,algorithm,key_enc,status) VALUES('classical-fixture','PS256',$1,'active')`, classical)
				require.NoError(t, err)
				if historical {
					encrypted, err := enc.EncryptBytes(make([]byte, 4032))
					require.NoError(t, err)
					require.NoError(t, repo.InsertPQC(ctx, "legacy-global", "CV-ML-DSA-65", PQCAlgorithmMLDSA65, encrypted, make([]byte, 1952)))
					require.NoError(t, repo.InsertPQCForOrg(ctx, org, "legacy-org", "CV-ML-DSA-65", PQCAlgorithmMLDSA65, encrypted, make([]byte, 1952)))
				}
				require.NoError(t, db.Migrate(pool))
				if historical {
					require.Error(t, PreparePQCUpgrade(ctx, pool, base64.RawURLEncoding.EncodeToString(make([]byte, 32))))
					var count int
					require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE pqc_key_format='circl-invalidated-v0'`).Scan(&count))
					require.Zero(t, count)
				}
				require.NoError(t, PreparePQCUpgrade(ctx, pool, encoded))
				require.NoError(t, PreparePQCUpgrade(ctx, pool, ""))
				var count int
				require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE pqc_algorithm IS NOT NULL AND status='active'`).Scan(&count))
				require.Zero(t, count, "disabled transition generates nothing")
				if historical {
					require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE action='key.pqc.experimental_invalidated'`).Scan(&count))
					require.Equal(t, 2, count)
					_, err = pool.Exec(ctx, `UPDATE signing_keys SET status='active' WHERE kid='legacy-global'`)
					require.Error(t, err)
				}
				// Old writers are rejected even before a new native key has been generated.
				require.Error(t, repo.InsertPQC(ctx, "old-writer", "CV-ML-DSA-65", PQCAlgorithmMLDSA65, []byte{1}, nil))
				if enabled {
					// Two independent pools/process-equivalent instances race on bootstrap.
					cfg := pool.Config().Copy()
					second, err := pgxpool.NewWithConfig(ctx, cfg)
					require.NoError(t, err)
					defer second.Close()
					var signers [2]*PQCSigner
					var errs [2]error
					var wg sync.WaitGroup
					for i, p := range []*pgxpool.Pool{pool, second} {
						wg.Add(1)
						go func() { defer wg.Done(); signers[i], errs[i] = NewPQCSigner(ctx, p, kek) }()
					}
					wg.Wait()
					require.NoError(t, errs[0])
					require.NoError(t, errs[1])
					require.Equal(t, signers[0].KID(), signers[1].KID())
					// Also cross the OS-process boundary: both workers resolve the same SQL key.
					parsed, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
					require.NoError(t, err)
					parsed.Path = "/" + pool.Config().ConnConfig.Database
					var outputs [2][]byte
					for i := range outputs {
						wg.Add(1)
						go func() {
							defer wg.Done()
							cmd := exec.Command(os.Args[0], "-test.run=^TestNativePQCProcessReplica$", "-test.v")
							cmd.Env = append(os.Environ(), "PQC_REPLICA_WORKER=1", "TEST_DATABASE_URL="+parsed.String())
							outputs[i], errs[i] = cmd.CombinedOutput()
						}()
					}
					wg.Wait()
					for i := range outputs {
						require.NoError(t, errs[i], string(outputs[i]))
						require.Contains(t, string(outputs[i]), "REPLICA_KID:"+signers[0].KID())
					}

					native, err := repo.GetActivePQC(ctx)
					require.NoError(t, err)
					require.Equal(t, nativePQCFormat, native.KeyFormat)
					seed, err := enc.DecryptBytes(native.KeyEnc)
					require.NoError(t, err)
					require.Len(t, seed, 32)
					clear(seed)
					restarted, err := NewPQCSigner(ctx, pool, kek)
					require.NoError(t, err)
					require.Equal(t, native.KID, restarted.KID())
					current, err := repo.GetActivePQC(ctx)
					require.NoError(t, err)
					require.Equal(t, native.KeyEnc, current.KeyEnc, "repeat upgrade preserves ciphertext")
					if historical {
						orgKey, err := repo.GetActivePQCForOrg(ctx, org)
						require.NoError(t, err)
						require.Equal(t, nativePQCFormat, orgKey.KeyFormat)
					}
					require.NoError(t, restarted.Rotate(ctx))
					require.NoError(t, signers[1].load(ctx))
					require.Equal(t, restarted.KID(), signers[1].KID())
					require.NotEqual(t, native.KID, restarted.KID())
					signature, err := restarted.Sign(ctx, []byte("replica"))
					require.NoError(t, err)
					require.True(t, signers[1].Verify([]byte("replica"), signature))
					// Corrupt native material must not become a fresh key or a reset candidate.
					_, err = pool.Exec(ctx, `UPDATE signing_keys SET key_enc=$1 WHERE kid=$2`, []byte{1}, restarted.KID())
					require.NoError(t, err)
					_, err = NewPQCSigner(ctx, pool, kek)
					require.Error(t, err)
					current, err = repo.GetActivePQC(ctx)
					require.NoError(t, err)
					require.Equal(t, restarted.KID(), current.KID)
				}
				var unchanged []byte
				var status string
				require.NoError(t, pool.QueryRow(ctx, `SELECT key_enc,status FROM signing_keys WHERE kid='classical-fixture'`).Scan(&unchanged, &status))
				require.Equal(t, classical, unchanged)
				require.Equal(t, "active", status)
				downSQL, readErr := db.HistoricalMigration("000217_native_mldsa_seed.down.sql")
				require.NoError(t, readErr)
				_, downErr := pool.Exec(ctx, string(downSQL))
				if historical || enabled {
					require.Error(t, downErr, "the unchanged SQL custody guard independently blocks rollback")
				} else {
					require.NoError(t, downErr)
					upSQL, readErr := db.HistoricalMigration("000217_native_mldsa_seed.up.sql")
					require.NoError(t, readErr)
					_, upErr := pool.Exec(ctx, string(upSQL))
					require.NoError(t, upErr)
				}
				identity, err := db.SelectedMigrationIdentity()
				require.NoError(t, err)
				rollbackReason := "admitted lineage boundary"
				if identity.Head > identity.Baseline {
					rollbackReason = "future migration rollback requires supported snapshot recovery"
				}
				require.ErrorContains(t, db.MigrateTo(pool, identity.Baseline-1), rollbackReason)
				version, dirty, err := db.MigrateVersion(pool)
				require.NoError(t, err)
				require.Equal(t, identity.Head, version)
				require.False(t, dirty)
				require.NoError(t, db.Migrate(pool))
			})
		}
	}
}

func TestNativePQCUpgradeRejectsUnknown(t *testing.T) {
	for _, kind := range []string{"unknown-algorithm", "wrong-family", "wrong-purpose", "ciphertext", "short-expanded"} {
		t.Run(kind, func(t *testing.T) {
			pool := pqcUpgradePool(t)
			ctx := context.Background()
			kek := testKEK()
			enc := clavexcrypto.NewEncryptorFromKey(kek)
			algorithm, family, purpose := "CV-ML-DSA-65", PQCAlgorithmMLDSA65, "sig"
			raw := make([]byte, 4032)
			if kind == "unknown-algorithm" {
				algorithm = "unknown"
			}
			if kind == "wrong-family" {
				family = "unknown"
			}
			if kind == "wrong-purpose" {
				purpose = "enc"
			}
			if kind == "short-expanded" {
				raw = raw[:32]
			}
			cipher, err := enc.EncryptBytes(raw)
			require.NoError(t, err)
			if kind == "ciphertext" {
				cipher[15] ^= 1
			}
			_, err = pool.Exec(ctx, `INSERT INTO signing_keys(kid,algorithm,pqc_algorithm,key_use,key_enc,status) VALUES('bad',$1,$2,$3,$4,'active')`, algorithm, family, purpose, cipher)
			require.NoError(t, err)
			require.NoError(t, db.Migrate(pool))
			require.Error(t, PreparePQCUpgrade(ctx, pool, base64.RawURLEncoding.EncodeToString(kek[:])))
			var count int
			require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_logs WHERE action='key.pqc.experimental_invalidated'`).Scan(&count))
			require.Zero(t, count)
		})
	}
}

// Run explicitly under GOFIPS140=v1.0.0. Unsupported module selection must
// return errors; production must not turn FIPS off to make key generation work.
func TestNativePQCUnsupportedFIPS(t *testing.T) {
	if os.Getenv("PQC_EXPECT_UNSUPPORTED_FIPS") != "1" {
		t.Skip("requires explicit unsupported Go FIPS module selection")
	}
	_, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.Error(t, err)
	_, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, 32))
	require.Error(t, err)
	_, err = mldsa.NewPublicKey(mldsa.MLDSA65(), make([]byte, 1952))
	require.Error(t, err)
}

func TestNativePQCProcessReplica(t *testing.T) {
	if os.Getenv("PQC_REPLICA_WORKER") != "1" {
		t.Skip("spawned only by the disposable upgrade fixture")
	}
	pool := orgSignerPool(t)
	ctx := context.Background()
	s, err := NewPQCSigner(ctx, pool, testKEK())
	require.NoError(t, err)
	signature, err := s.Sign(ctx, []byte("independent replica"))
	require.NoError(t, err)
	require.True(t, s.Verify([]byte("independent replica"), signature))
	t.Log("REPLICA_KID:" + s.KID())
}
