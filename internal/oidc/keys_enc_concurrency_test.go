package oidc

import (
	"context"
	"sync"
	"testing"

	"github.com/clavex-eu/clavex/internal/db"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwe"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/stretchr/testify/require"
)

func TestEncryptionCustodyConcurrentBootstrapAndAtomicRotation(t *testing.T) {
	pool := pqcUpgradePool(t)
	ctx := context.Background()
	require.NoError(t, db.Migrate(pool))
	var sets [8]*EncKeySet
	var failures [8]error
	var wg sync.WaitGroup
	for i := range sets {
		wg.Add(1)
		go func() { defer wg.Done(); sets[i], failures[i] = NewEncKeySet(ctx, pool, testKEK()) }()
	}
	wg.Wait()
	for i := range sets {
		require.NoError(t, failures[i])
		require.Equal(t, string(sets[0].JWKObject()), string(sets[i].JWKObject()))
	}
	var count int
	require.NoError(t, pool.QueryRow(ctx, `SELECT count(*) FROM signing_keys WHERE key_use='enc'`).Scan(&count))
	require.Equal(t, 1, count)
	key, err := jwk.ParseKey(sets[0].JWKObject())
	require.NoError(t, err)
	ciphertext, err := jwe.Encrypt([]byte("request encrypted before rotation"), jwe.WithKey(jwa.RSA_OAEP_256, key), jwe.WithContentEncryption(jwa.A256GCM))
	require.NoError(t, err)
	repo := repository.NewSigningKeyRepository(pool)
	original, err := repo.GetActiveEnc(ctx)
	require.NoError(t, err)
	// Reusing the unique kid forces an insert failure after attempted retirement.
	require.Error(t, repo.ReplaceInstallationEncryptionKey(ctx, original.KID, original.Algorithm, original.KeyEnc, false))
	after, err := repo.GetActiveEnc(ctx)
	require.NoError(t, err)
	require.Equal(t, original.KID, after.KID)
	require.Equal(t, original.KeyEnc, after.KeyEnc)
	require.NoError(t, sets[0].Rotate(ctx))
	require.NotEqual(t, string(sets[0].JWKObject()), string(sets[1].JWKObject()))
	plaintext, err := sets[0].DecryptJWE(string(ciphertext))
	require.NoError(t, err)
	require.Equal(t, "request encrypted before rotation", plaintext)
	require.NoError(t, sets[1].load(ctx))
	require.Equal(t, string(sets[0].JWKObject()), string(sets[1].JWKObject()))
}
