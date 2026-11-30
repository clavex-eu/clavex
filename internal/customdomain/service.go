// Package customdomain admits customer operations after existing IAM admission.
// It does not authenticate callers or grant resource permissions. Repositories
// remain persistence primitives; platform SaaS provisioning is separate.
package customdomain

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/clavex-eu/clavex/internal/capability"
	"github.com/clavex-eu/clavex/internal/domainverify"
	"github.com/clavex-eu/clavex/internal/repository"
	"github.com/google/uuid"
)

var ErrBusinessRequired = errors.New("business_entitlement_required")
var ErrCertificate = errors.New("invalid certificate")
var ErrHostname = errors.New("domain must be a valid plain DNS hostname")
var ErrVerificationNotConfigured = errors.New("domain verification not configured")
var ErrOwnershipUnavailable = errors.New("domain ownership verification unavailable")
var ErrOwnership = errors.New("domain ownership verification failed")
var ErrFallbackRequired = errors.New("confirm the configured canonical tenant fallback before deleting an active domain")

type Store interface {
	Create(context.Context, uuid.UUID, string) (*repository.CustomDomain, error)
	GetForOrg(context.Context, uuid.UUID, uuid.UUID) (*repository.CustomDomain, error)
	MutateLocked(context.Context, uuid.UUID, uuid.UUID, string, func(*repository.CustomDomain) (repository.DomainMutation, error)) (*repository.CustomDomain, error)
}
type Encryptor interface{ EncryptBytes([]byte) ([]byte, error) }

type Service struct {
	repo       Store
	policy     capability.Policy
	resolver   domainverify.Resolver
	target     string
	invalidate func(context.Context, string)
}

func New(repo Store, policy capability.Policy, resolver domainverify.Resolver, target string, invalidate func(context.Context, string)) *Service {
	return &Service{repo: repo, policy: policy, resolver: resolver, target: strings.TrimSuffix(target, "."), invalidate: invalidate}
}
func NormalizeHostname(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	if len(host) > 253 || !strings.Contains(host, ".") || net.ParseIP(host) != nil {
		return "", ErrHostname
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", ErrHostname
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", ErrHostname
			}
		}
	}
	return host, nil
}
func (s *Service) eligible(op capability.Operation) error {
	if !s.policy.Evaluate(op).Permitted {
		return ErrBusinessRequired
	}
	return nil
}
func (s *Service) invalidated(ctx context.Context, host string) {
	if s.invalidate != nil {
		s.invalidate(ctx, host)
	}
}
func (s *Service) Create(ctx context.Context, org uuid.UUID, raw string) (*repository.CustomDomain, error) {
	host, err := NormalizeHostname(raw)
	if err != nil {
		return nil, err
	}
	if err = s.eligible(capability.DomainConfigure()); err != nil {
		return nil, err
	}
	d, err := s.repo.Create(ctx, org, host)
	if err == nil {
		s.invalidated(ctx, host)
	}
	return d, err
}
func (s *Service) owned(ctx context.Context, org, id uuid.UUID) (*repository.CustomDomain, error) {
	d, err := s.repo.GetForOrg(ctx, id, org)
	if err != nil {
		return nil, err
	}
	if host, err := NormalizeHostname(d.Domain); err != nil || host != d.Domain {
		return nil, ErrHostname
	}
	return d, nil
}
func (s *Service) ownership(ctx context.Context, host string) error {
	if s.target == "" || s.resolver == nil {
		return ErrVerificationNotConfigured
	}
	lookup, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cname, err := s.resolver.LookupCNAME(lookup, host)
	if err != nil {
		return ErrOwnershipUnavailable
	}
	if !domainverify.Matches(cname, s.target) {
		return ErrOwnership
	}
	return nil
}
func (s *Service) Verify(ctx context.Context, org, id uuid.UUID) (*repository.CustomDomain, error) {
	return s.verify(ctx, org, id, false)
}

// VerifyPending never resurrects a failed or deleted record from an old worker
// observation. Only this trusted worker method selects the pending-only mode.
func (s *Service) VerifyPending(ctx context.Context, org, id uuid.UUID) (*repository.CustomDomain, error) {
	return s.verify(ctx, org, id, true)
}
func (s *Service) verify(ctx context.Context, org, id uuid.UUID, pendingOnly bool) (*repository.CustomDomain, error) {
	d, err := s.owned(ctx, org, id)
	if err != nil {
		return nil, err
	}
	if pendingOnly && d.Status != "pending" {
		return d, nil
	}
	proof := s.ownership(ctx, d.Domain)
	if errors.Is(proof, ErrVerificationNotConfigured) {
		return nil, proof
	}
	_, err = s.repo.MutateLocked(ctx, id, org, d.Domain, func(current *repository.CustomDomain) (repository.DomainMutation, error) {
		if pendingOnly && current.Status != "pending" {
			return repository.DomainMutation{}, nil
		}
		op := capability.DomainActivate()
		if current.Status == "active" {
			op = capability.DomainServeActive()
		}
		if err := s.eligible(op); err != nil {
			return repository.DomainMutation{}, err
		}
		if proof != nil {
			return repository.DomainMutation{Kind: "failed"}, nil
		}
		return repository.DomainMutation{Kind: "activate"}, nil
	})
	if err != nil {
		return nil, err
	}
	s.invalidated(ctx, d.Domain)
	d, err = s.repo.GetForOrg(ctx, id, org)
	if err != nil {
		return nil, err
	}
	if proof != nil {
		return d, ErrOwnership
	}
	return d, nil
}
func ValidateCertificate(certPEM, keyPEM, host string) (time.Time, error) {
	pair, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return time.Time{}, errors.New("certificate and private key do not match or are malformed")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return time.Time{}, errors.New("could not parse leaf certificate")
	}
	if err = leaf.VerifyHostname(host); err != nil {
		return time.Time{}, errors.New("certificate does not cover the registered domain")
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return time.Time{}, errors.New("certificate is not yet valid")
	}
	if !now.Before(leaf.NotAfter) {
		return time.Time{}, errors.New("certificate has expired")
	}
	return leaf.NotAfter, nil
}
func (s *Service) StoreCertificate(ctx context.Context, org, id uuid.UUID, cert, key string, enc Encryptor) (time.Time, error) {
	d, err := s.owned(ctx, org, id)
	if err != nil {
		return time.Time{}, err
	}
	expiry, err := ValidateCertificate(cert, key, d.Domain)
	if err != nil {
		return time.Time{}, fmt.Errorf("%w: %v", ErrCertificate, err)
	}
	if err = s.ownership(ctx, d.Domain); err != nil {
		if errors.Is(err, ErrOwnership) {
			if revokeErr := s.revokeOwnership(ctx, org, id, d.Domain); revokeErr != nil {
				return time.Time{}, revokeErr
			}
		}
		return time.Time{}, err
	}
	if enc == nil {
		return time.Time{}, errors.New("certificate encryption unavailable")
	}
	encrypted, err := enc.EncryptBytes([]byte(key))
	if err != nil {
		return time.Time{}, err
	}
	_, err = s.repo.MutateLocked(ctx, id, org, d.Domain, func(current *repository.CustomDomain) (repository.DomainMutation, error) {
		op := capability.DomainConfigure()
		if current.Status == "active" {
			op = capability.DomainMaintainActiveTLS()
		}
		if err := s.eligible(op); err != nil {
			return repository.DomainMutation{}, err
		}
		return repository.DomainMutation{Kind: "certificate", CertPEM: cert, KeyEnc: encrypted, Expiry: &expiry}, nil
	})
	if err == nil {
		s.invalidated(ctx, d.Domain)
	}
	return expiry, err
}
func (s *Service) RevertCertificate(ctx context.Context, org, id uuid.UUID) error {
	d, err := s.owned(ctx, org, id)
	if err != nil {
		return err
	}
	if err = s.ownership(ctx, d.Domain); err != nil {
		if errors.Is(err, ErrOwnership) {
			if revokeErr := s.revokeOwnership(ctx, org, id, d.Domain); revokeErr != nil {
				return revokeErr
			}
		}
		return err
	}
	_, err = s.repo.MutateLocked(ctx, id, org, d.Domain, func(current *repository.CustomDomain) (repository.DomainMutation, error) {
		op := capability.DomainConfigure()
		if current.Status == "active" {
			op = capability.DomainRecoverActiveTLS()
		}
		if err := s.eligible(op); err != nil {
			return repository.DomainMutation{}, err
		}
		return repository.DomainMutation{Kind: "acme"}, nil
	})
	if err == nil {
		s.invalidated(ctx, d.Domain)
	}
	return err
}

// confirmFallback is trusted management code checking the configured canonical
// tenant route and explicit operator acknowledgement, never a paid exemption.
func (s *Service) Delete(ctx context.Context, org, id uuid.UUID, confirmFallback func(*repository.CustomDomain) error) error {
	d, err := s.repo.GetForOrg(ctx, id, org)
	if err != nil {
		return err
	}
	_, err = s.repo.MutateLocked(ctx, id, org, d.Domain, func(current *repository.CustomDomain) (repository.DomainMutation, error) {
		if current.Status == "active" {
			if confirmFallback == nil {
				return repository.DomainMutation{}, ErrFallbackRequired
			}
			if err := confirmFallback(current); err != nil {
				return repository.DomainMutation{}, err
			}
		}
		if err := s.eligible(capability.DomainDisableDelete()); err != nil {
			return repository.DomainMutation{}, err
		}
		return repository.DomainMutation{Kind: "delete"}, nil
	})
	if err == nil {
		s.invalidated(ctx, d.Domain)
	}
	return err
}

// A confirmed DNS mismatch is a security revocation, not a commercial operation.
// Resolver unavailability only denies the attempted TLS change; it is not proof
// that a previously active owner's DNS has changed.
func (s *Service) revokeOwnership(ctx context.Context, org, id uuid.UUID, host string) error {
	_, err := s.repo.MutateLocked(ctx, id, org, host, func(current *repository.CustomDomain) (repository.DomainMutation, error) {
		if current.Status == "active" {
			return repository.DomainMutation{Kind: "failed"}, nil
		}
		return repository.DomainMutation{}, nil
	})
	if err == nil {
		s.invalidated(ctx, host)
	}
	return err
}
