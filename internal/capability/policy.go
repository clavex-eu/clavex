// Package capability evaluates commercial eligibility, never IAM authority.
// It is intentionally not wired to any existing feature in R5B.
package capability

import (
	"errors"

	"github.com/clavex-eu/clavex/internal/license"
)

type Class string

const (
	PaidConfiguration  Class = "paid_configuration"
	PaidConsumption    Class = "paid_consumption"
	SafetyContinuity   Class = "safety_continuity"
	ReadExport         Class = "read_export"
	DisableDelete      Class = "disable_delete"
	Recovery           Class = "recovery"
	CommunityOperation Class = "community_operation"
)

type Reason string

const (
	BusinessRequired  Reason = "business_entitlement_required"
	PaidEligible      Reason = "paid_eligible"
	NoLicenceRequired Reason = "no_licence_required"
	UnknownOperation  Reason = "unknown_operation"
)

// Decision is commercial eligibility only. Permitted does NOT authenticate,
// authorize a tenant/resource, validate a protocol or override an IAM denial.
// No licence, tenant, principal or credential data is exposed by the decision.
type Decision struct {
	Permitted bool
	Class     Class
	Reason    Reason
}

// Operation is opaque: callers select named server-side operations after
// validating the real request and resource. Never bind a request flag to an
// exception. There is deliberately no string/int constructor or HTTP adapter.
type Operation struct{ code uint8 }

var ErrUntrustedOperation = errors.New("capability operation must be classified by server code")
var ErrAuthorizationRequired = errors.New("capability admission requires prior authorization")

func (*Operation) UnmarshalJSON([]byte) error { return ErrUntrustedOperation }
func (*Operation) UnmarshalText([]byte) error { return ErrUntrustedOperation }

func WSFedConfigure() Operation              { return Operation{1} }
func WSFedIssue() Operation                  { return Operation{2} }
func WSFedReadMetadata() Operation           { return Operation{3} }
func WSFedLogout() Operation                 { return Operation{4} }
func WSFedDisableDelete() Operation          { return Operation{5} }
func WSFedRecoverConfigured() Operation      { return Operation{6} }
func DomainConfigure() Operation             { return Operation{7} }
func DomainActivate() Operation              { return Operation{8} }
func DomainServeActive() Operation           { return Operation{9} }
func DomainMaintainActiveTLS() Operation     { return Operation{10} }
func DomainReadExport() Operation            { return Operation{11} }
func DomainDisableDelete() Operation         { return Operation{12} }
func DomainRecoverActiveTLS() Operation      { return Operation{13} }
func BYOKImportReplace() Operation           { return Operation{14} }
func BYOKReadPublic() Operation              { return Operation{15} }
func BYOKUseExisting() Operation             { return Operation{16} }
func BYOKGenerateTenant() Operation          { return Operation{17} }
func BYOKRotateGenerated() Operation         { return Operation{18} }
func BYOKRemoveCustomerControl() Operation   { return Operation{19} }
func BYOKRecoverGenerated() Operation        { return Operation{20} }
func NativeSIEMConfigure() Operation         { return Operation{21} }
func NativeSIEMSend() Operation              { return Operation{22} }
func NativeSIEMRead() Operation              { return Operation{23} }
func NativeSIEMDisableDelete() Operation     { return Operation{24} }
func NativeSIEMRecoverConfigured() Operation { return Operation{25} }
func AuditRecord() Operation                 { return Operation{26} }
func AuditExport() Operation                 { return Operation{27} }
func CommunitySinkConfigure() Operation      { return Operation{28} }
func CommunitySinkSend() Operation           { return Operation{29} }
func DefaultTenantRouting() Operation        { return Operation{30} }

func classify(op Operation) (Class, bool) {
	switch op.code {
	case 1, 7, 8, 14, 21:
		return PaidConfiguration, true
	case 2, 22:
		return PaidConsumption, true
	case 6, 25:
		return Recovery, true
	case 3, 11, 15, 23, 27:
		return ReadExport, false
	case 4, 9, 10, 16, 18, 26:
		return SafetyContinuity, false
	case 5, 12, 19, 24:
		return DisableDelete, false
	case 13, 20:
		return Recovery, false
	case 17, 28, 29, 30:
		return CommunityOperation, false
	default:
		return "", false
	}
}

// Policy holds only a trusted snapshot reader, not a cached paid boolean.
// The provider should be Checker.State, not a SQL query or token parser.
// New does not read it, and Evaluate reads it at most once per paid admission.
type Policy struct{ snapshot func() license.State }

func New(snapshot func() license.State) Policy { return Policy{snapshot: snapshot} }

// Evaluate is for trusted service/worker admission points after their existing
// authorization. It has no side effects, I/O, locks, token or licence fallback.
// Safety operations retain their security requirements outside this function.
func (p Policy) Evaluate(op Operation) Decision {
	class, paid := classify(op)
	if class == "" {
		return Decision{Reason: UnknownOperation}
	}
	if !paid {
		return Decision{Permitted: true, Class: class, Reason: NoLicenceRequired}
	}
	if p.snapshot != nil && p.snapshot().HasBusinessEntitlement() {
		return Decision{Permitted: true, Class: class, Reason: PaidEligible}
	}
	return Decision{Class: class, Reason: BusinessRequired}
}

// AfterAuthorization preserves the original authentication/tenant/resource
// error and does not consult the licence provider when it fails. The closure
// is trusted server code; no caller-supplied "authorized" bool is accepted.
// It does not replace the application's authentication or resource middleware.
func (p Policy) AfterAuthorization(authorize func() error, op Operation) (Decision, error) {
	if authorize == nil {
		return Decision{}, ErrAuthorizationRequired
	}
	if err := authorize(); err != nil {
		return Decision{}, err
	}
	return p.Evaluate(op), nil
}
