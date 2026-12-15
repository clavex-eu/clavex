package repository

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// AuthCode is the DB representation of an authorization code.
type AuthCode struct {
	Federation    *FederatedCodeProvenance
	ID            uuid.UUID
	OrgID         uuid.UUID
	ClientID      string
	UserID        uuid.UUID
	CodeHash      string
	RedirectURI   string
	Scope         string
	Nonce         string
	PKCEChallenge string
	PKCEMethod    string
	AuthTime      int64
	ExpiresAt     time.Time
	UsedAt        *time.Time
	CreatedAt     time.Time
	// AuthorizationDetails is the RFC 9396 RAR array (nil = not a RAR request).
	AuthorizationDetails []map[string]any
	// Acr is the Authentication Context Class Reference value achieved (OIDC Core §2).
	Acr string
	// AccessTokenJTI is the jti of the access token issued from this code.
	// Set after the token exchange; used for revocation on code replay (RFC 6749 §4.1.2).
	AccessTokenJTI string
	// RefreshFamilyID is the family_id of the refresh token issued from this code.
	// Set alongside AccessTokenJTI; used for targeted family revocation on replay.
	RefreshFamilyID uuid.UUID
	// ClaimsParam is the raw JSON value of the OIDC claims request parameter
	// (OIDC Core §5.5). Forwarded to the access token for userinfo claim delivery.
	ClaimsParam string
	// ExtraClaims carries claims injected by the login flow engine.
	ExtraClaims map[string]any
	// DpopJKT is the JWK Thumbprint committed at authorization time via dpop_jkt
	// (RFC 9449 §10). If set, the token endpoint must receive a DPoP proof whose
	// JWK thumbprint matches this value.
	DpopJKT string
}

// CreateAuthCodeParams holds the fields for creating an authorization code.
type CreateAuthCodeParams struct {
	OpenIDFederationRevision *string
	OrgID                    uuid.UUID
	ClientID                 string
	UserID                   uuid.UUID
	CodeHash                 string
	RedirectURI              string
	Scope                    string
	Nonce                    string
	PKCEChallenge            string
	PKCEMethod               string
	AuthTime                 int64
	ExpiresAt                time.Time
	// AuthorizationDetails is the optional RFC 9396 RAR JSON array.
	AuthorizationDetails []map[string]any
	// Acr is the ACR value to store (empty string = not set).
	Acr string
	// ClaimsParam is the raw JSON of the OIDC claims request parameter (OIDC Core §5.5).
	ClaimsParam string
	// ExtraClaims carries claims injected by the login flow engine.
	ExtraClaims map[string]any
	// DpopJKT is the JWK Thumbprint committed via dpop_jkt in the authorization request.
	DpopJKT string
}

// AuthCodeRepository manages authorization code persistence.
type AuthCodeRepository struct {
	pool Querier
}

func NewAuthCodeRepository(pool Querier) *AuthCodeRepository {
	return &AuthCodeRepository{pool: pool}
}

func (r *AuthCodeRepository) Create(ctx context.Context, p CreateAuthCodeParams) error {
	pve, ok := ctx.Value(federationCodeContextKey{}).(FederatedCodeProvenance)
	if !ok {
		if ctx.Value(legacyFederationContextKey{}) == nil {
			return pgx.BeginFunc(ctx, r.pool, func(tx pgx.Tx) error { return NewAuthCodeRepository(tx).create(ctx, p, nil) })
		}
		return r.federationTransaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
			active, err := LockFederationCutover(ctx, tx)
			if err != nil {
				return err
			}
			if active {
				return ErrFederationAuthority
			}
			return NewAuthCodeRepository(tx).create(ctx, p, nil)
		})
	}
	var roles []string
	if pve.Broker != nil {
		broker := *pve.Broker
		roles, broker.RoleNames = broker.RoleNames, nil
		pve.Broker = &broker
	}
	b, err := json.Marshal(pve)
	if err != nil {
		return err
	}
	return r.federationTransaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockFederatedBinding(ctx, tx, p.OrgID, p.UserID, p.ClientID, pve); err != nil {
			return err
		}
		if len(roles) > 0 {
			if err := applyBrokerRoleGrants(ctx, r.pool.(*pgxpool.Pool), tx, p, pve, roles); err != nil {
				return err
			}
		}
		return NewAuthCodeRepository(tx).create(ctx, p, b)
	})
}

func (r *AuthCodeRepository) federationTransaction(ctx context.Context, fn func(context.Context, pgx.Tx) error) error {
	pool, ok := r.pool.(*pgxpool.Pool)
	if !ok {
		return ErrFederationAuthority
	}
	return NewFederatedIdentityRepository(pool).Transaction(ctx, fn)
}

// FinalizeFederatedCode commits token persistence and the issuance claim together.
func (r *AuthCodeRepository) FinalizeFederatedCode(ctx context.Context, ac *AuthCode, jti string, family uuid.UUID, persist func(context.Context) error) error {
	return r.federationTransaction(ctx, func(ctx context.Context, tx pgx.Tx) error {
		if err := lockHumanSource(ctx, tx); err != nil {
			return err
		}
		if ac.Federation != nil {
			if err := lockFederatedBinding(ctx, tx, ac.OrgID, ac.UserID, ac.ClientID, *ac.Federation); err != nil {
				return err
			}
		}
		if err := bindHumanCode(ctx, tx, ac, family); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE authorization_codes SET access_token_jti=$2,refresh_family_id=$3
			WHERE id=$1 AND used_at IS NOT NULL AND COALESCE(access_token_jti,'')='' AND expires_at>clock_timestamp()`, ac.ID, jti, family)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrFederationAuthority
		}
		return persist(ctx)
	})
}

func (r *AuthCodeRepository) create(ctx context.Context, p CreateAuthCodeParams, provenance []byte) error {
	var authDetailsJSON []byte
	if len(p.AuthorizationDetails) > 0 {
		b, err := json.Marshal(p.AuthorizationDetails)
		if err != nil {
			return fmt.Errorf("marshal authorization_details: %w", err)
		}
		authDetailsJSON = b
	}
	extraClaimsJSON := []byte("{}")
	if len(p.ExtraClaims) > 0 {
		b, err := json.Marshal(p.ExtraClaims)
		if err != nil {
			return fmt.Errorf("marshal extra_claims: %w", err)
		}
		extraClaimsJSON = b
	}
	var id uuid.UUID
	err := r.pool.QueryRow(ctx, `
 INSERT INTO authorization_codes
			(org_id, client_id, user_id, code_hash, redirect_uri, scope, nonce, pkce_challenge, pkce_method, auth_time, expires_at, authorization_details, acr, claims_param, extra_claims, dpop_jkt, federation_provenance, openid_federation_revision)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) RETURNING id
 `, p.OrgID, p.ClientID, p.UserID, p.CodeHash, p.RedirectURI, p.Scope,
		nullStr(p.Nonce), nullStr(p.PKCEChallenge), nullStr(p.PKCEMethod), p.AuthTime, p.ExpiresAt, authDetailsJSON, p.Acr,
		nullStr(p.ClaimsParam), extraClaimsJSON, nullStr(p.DpopJKT), provenance, p.OpenIDFederationRevision,
	).Scan(&id)
	if err != nil {
		return err
	}
	return attachHumanCode(ctx, r.pool, p, id)
}

// Consume atomically marks the code as used and returns it.
// Returns an error if not found or already used.
func (r *AuthCodeRepository) Consume(ctx context.Context, codeHash string) (*AuthCode, error) {
	ac := &AuthCode{}
	var authDetailsRaw []byte
	var extraClaimsRaw, federationRaw []byte
	err := r.pool.QueryRow(ctx, `
		UPDATE authorization_codes
		SET used_at = NOW()
		WHERE code_hash = $1 AND used_at IS NULL AND expires_at > NOW()
		RETURNING id, org_id, client_id, user_id, code_hash, redirect_uri, scope,
		          COALESCE(nonce,''), COALESCE(pkce_challenge,''), COALESCE(pkce_method,''),
		          COALESCE(auth_time,0), expires_at, used_at, created_at, authorization_details,
		          COALESCE(acr,''), COALESCE(claims_param,''), COALESCE(extra_claims,'{}'),
		          COALESCE(dpop_jkt,''), federation_provenance
	`, codeHash).Scan(
		&ac.ID, &ac.OrgID, &ac.ClientID, &ac.UserID, &ac.CodeHash,
		&ac.RedirectURI, &ac.Scope, &ac.Nonce, &ac.PKCEChallenge, &ac.PKCEMethod,
		&ac.AuthTime, &ac.ExpiresAt, &ac.UsedAt, &ac.CreatedAt, &authDetailsRaw,
		&ac.Acr, &ac.ClaimsParam, &extraClaimsRaw, &ac.DpopJKT, &federationRaw,
	)
	if err != nil {
		return nil, fmt.Errorf("consume authorization code: %w", err)
	}
	if len(federationRaw) > 0 {
		if err := json.Unmarshal(federationRaw, &ac.Federation); err != nil || ac.Federation == nil {
			return nil, ErrFederationAuthority
		}
	}
	if len(authDetailsRaw) > 0 {
		_ = json.Unmarshal(authDetailsRaw, &ac.AuthorizationDetails)
	}
	if len(extraClaimsRaw) > 0 && string(extraClaimsRaw) != "{}" {
		_ = json.Unmarshal(extraClaimsRaw, &ac.ExtraClaims)
	}
	return ac, nil
}

func nullStr(s string) interface{} {
	if s == "" {
		return nil
	}
	return s
}

// GetUsedByHash returns a previously-consumed authorization code so the caller
// can revoke the tokens that were issued from it (RFC 6749 §4.1.2).
// Returns nil, nil if no used code with that hash exists.
func (r *AuthCodeRepository) GetUsedByHash(ctx context.Context, codeHash string) (*AuthCode, error) {
	ac := &AuthCode{}
	var jti *string
	var familyID *uuid.UUID
	err := r.pool.QueryRow(ctx, `
		SELECT id, org_id, client_id, user_id, code_hash,
		       COALESCE(access_token_jti,''), refresh_family_id, redirect_uri,
		       COALESCE(pkce_challenge,''), COALESCE(pkce_method,''), COALESCE(dpop_jkt,'')
		FROM   authorization_codes
		WHERE  code_hash = $1 AND used_at IS NOT NULL
	`, codeHash).Scan(&ac.ID, &ac.OrgID, &ac.ClientID, &ac.UserID, &ac.CodeHash, &jti, &familyID, &ac.RedirectURI, &ac.PKCEChallenge, &ac.PKCEMethod, &ac.DpopJKT)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("lookup used authorization code: %w", err)
	}
	if jti != nil {
		ac.AccessTokenJTI = *jti
	}
	if familyID != nil {
		ac.RefreshFamilyID = *familyID
	}
	return ac, nil
}

// SetRevocationData records the access token JTI and refresh token family_id
// from a successful code exchange before returning tokens; both values are used
// together for targeted revocation if the code is later replayed (RFC 6749 §4.1.2).
func (r *AuthCodeRepository) SetRevocationData(ctx context.Context, codeHash, jti string, familyID uuid.UUID) error {
	_, err := r.pool.Exec(ctx,
		`UPDATE authorization_codes SET access_token_jti = $1, refresh_family_id = $2 WHERE code_hash = $3`,
		jti, familyID, codeHash,
	)
	return err
}
