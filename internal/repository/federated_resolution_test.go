package repository

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
)

func TestFederatedSubjectDigestPreservesFID01Namespace(t *testing.T) {
	const subject = "synthetic-pseudonym"
	org := uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa")
	provider := uuid.MustParse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")
	key := bytes.Repeat([]byte{'0'}, 32)
	identity := VerifiedFederatedIdentity{
		Protocol: "saml2", Issuer: "https://issuer.example/idp", Scope: "https://sp.example/metadata",
		Format:        "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent",
		NameQualifier: "https://issuer.example/idp", SPNameQualifier: "https://sp.example/metadata",
	}
	require.NoError(t, identity.DigestSubject(key, org, provider, subject))
	require.Equal(t, "ec17fe227209792840bbfe93385121b755435be235900fc66e9ae5345b6585e7", hex.EncodeToString(identity.Digest))

	t.Run("tenant and provider scope", func(t *testing.T) {
		other := identity
		require.NoError(t, other.DigestSubject(key, uuid.New(), provider, subject))
		require.NotEqual(t, identity.Digest, other.Digest)
		require.NoError(t, other.DigestSubject(key, org, uuid.New(), subject))
		require.NotEqual(t, identity.Digest, other.Digest)
	})
	t.Run("issuer and audience scope", func(t *testing.T) {
		other := identity
		other.Issuer = "https://another.example/idp"
		require.NoError(t, other.DigestSubject(key, org, provider, subject))
		require.NotEqual(t, identity.Digest, other.Digest)
		other = identity
		other.Scope = "https://another.example/sp"
		require.NoError(t, other.DigestSubject(key, org, provider, subject))
		require.NotEqual(t, identity.Digest, other.Digest)
	})
	t.Run("transient subjects cannot carry a lookup digest", func(t *testing.T) {
		other := identity
		other.Format = "urn:oasis:names:tc:SAML:2.0:nameid-format:transient"
		require.ErrorIs(t, other.DigestSubject(key, org, provider, subject), ErrFederationAuthority)
		require.Empty(t, other.Digest)
	})
}
