package service

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	activity_api "github.com/Heretek-AI/noosphere/server/activity/api"
	"github.com/Heretek-AI/noosphere/server/authz"
	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/ptr"
	"github.com/Heretek-AI/noosphere/server/variables"
	"github.com/smallstep/pkcs7"
	"software.sslmate.com/src/go-pkcs12"
)

type listCertificateAuthoritiesRequest struct{}

type listCertificateAuthoritiesResponse struct {
	CertificateAuthorities []*fleet.CertificateAuthoritySummary `json:"certificate_authorities"`
	Err                    error                                `json:"error,omitempty"`
}

func (r listCertificateAuthoritiesResponse) Error() error { return r.Err }

func listCertificateAuthoritiesEndpoint(ctx context.Context, req any, svc fleet.Service) (fleet.Errorer, error) {
	certAuths, err := svc.ListCertificateAuthorities(ctx)
	if err != nil {
		return listCertificateAuthoritiesResponse{Err: err}, nil
	}
	return listCertificateAuthoritiesResponse{
		CertificateAuthorities: certAuths,
	}, nil
}

func (svc *Service) ListCertificateAuthorities(ctx context.Context) ([]*fleet.CertificateAuthoritySummary, error) {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionList); err != nil {
		return nil, err
	}
	return svc.ds.ListCertificateAuthorities(ctx)
}

type getCertificateAuthorityRequest struct {
	ID uint `url:"id"`
}

type getCertificateAuthorityResponse struct {
	*fleet.CertificateAuthority
	Err error `json:"error,omitempty"`
}

func (r getCertificateAuthorityResponse) Error() error { return r.Err }

func getCertificateAuthorityEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getCertificateAuthorityRequest)
	certAuth, err := svc.GetCertificateAuthority(ctx, req.ID)
	if err != nil {
		return getCertificateAuthorityResponse{Err: err}, nil
	}
	return getCertificateAuthorityResponse{
		CertificateAuthority: certAuth,
	}, nil
}

func (svc *Service) GetCertificateAuthority(ctx context.Context, id uint) (*fleet.CertificateAuthority, error) {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return svc.ds.GetCertificateAuthorityByID(ctx, id, false)
}

type createCertificateAuthorityRequest struct {
	fleet.CertificateAuthorityPayload
}

type createCertificateAuthorityResponse struct {
	ID   uint         `json:"id,omitempty"`
	Name string       `json:"name,omitempty"`
	Type fleet.CAType `json:"type,omitempty"`
	Err  error        `json:"error,omitempty"`
}

func (r createCertificateAuthorityResponse) Error() error { return r.Err }

func createCertificateAuthorityEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*createCertificateAuthorityRequest)

	ca, err := svc.NewCertificateAuthority(ctx, req.CertificateAuthorityPayload)
	if err != nil {
		return createCertificateAuthorityResponse{Err: err}, nil
	}

	return createCertificateAuthorityResponse{ID: ca.ID, Name: *ca.Name, Type: fleet.CAType(ca.Type)}, nil
}

func (svc *Service) NewCertificateAuthority(ctx context.Context, p fleet.CertificateAuthorityPayload) (*fleet.CertificateAuthority, error) {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionWrite); err != nil {
		return nil, err
	}

	ca, groupKey, err := certificateAuthorityFromPayload(p)
	if err != nil {
		return nil, err
	}

	if field, reason := validateCALocal(ca, groupKey); reason != "" {
		field = fmt.Sprintf("certificate_authorities.%s", groupKey)
		if strings.HasSuffix(field, ".") {
			field = strings.TrimSuffix(field, ".")
		}
		return nil, fleet.NewInvalidArgumentError(field, reason)
	}

	if err := svc.verifyCAExternal(ctx, ca, groupKey); err != nil {
		return nil, &fleet.BadRequestError{
			Message: fmt.Sprintf("certificate_authorities.%s: %v", groupKey, err),
		}
	}

	created, err := svc.ds.NewCertificateAuthority(ctx, ca)
	if err != nil {
		var existsErr fleet.AlreadyExistsError
		if errors.As(err, &existsErr) {
			if groupKey == groupKeyNDES {
				return nil, &fleet.ConflictError{Message: existsErr.Error()}
			}
			return nil, newCANameConflictError("Couldn't add certificate authority. ", ptr.ValOrZero(ca.Name))
		}
		return nil, err
	}

	if activity := caAddedActivity(created.Type, ptr.ValOrZero(created.Name)); activity != nil {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
			return nil, ctxerr.Wrap(ctx, err, "creating activity for new certificate authority")
		}
	}

	return created, nil
}

type deleteCertificateAuthorityRequest struct {
	ID uint `url:"id"`
}

type deleteCertificateAuthorityResponse struct {
	Err error `json:"error,omitempty"`
}

func (r deleteCertificateAuthorityResponse) Error() error { return r.Err }
func (r deleteCertificateAuthorityResponse) Status() int  { return http.StatusNoContent }

func deleteCertificateAuthorityEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*deleteCertificateAuthorityRequest)

	err := svc.DeleteCertificateAuthority(ctx, req.ID)
	if err != nil {
		return &deleteCertificateAuthorityResponse{Err: err}, nil
	}

	return &deleteCertificateAuthorityResponse{}, nil
}

func (svc *Service) DeleteCertificateAuthority(ctx context.Context, certificateAuthorityID uint) error {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionWrite); err != nil {
		return err
	}

	summary, err := svc.ds.DeleteCertificateAuthority(ctx, certificateAuthorityID)
	if err != nil {
		return err
	}

	if activity := caDeletedActivity(summary.Type, summary.Name); activity != nil {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
			return ctxerr.Wrap(ctx, err, "creating activity for deleted certificate authority")
		}
	}
	return nil
}

type updateCertificateAuthorityRequest struct {
	ID uint `url:"id"`
	fleet.CertificateAuthorityUpdatePayload
}

type updateCertificateAuthorityResponse struct {
	Err error `json:"error,omitempty"`
}

func (r updateCertificateAuthorityResponse) Error() error { return r.Err }

func updateCertificateAuthorityEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*updateCertificateAuthorityRequest)

	err := svc.UpdateCertificateAuthority(ctx, req.ID, req.CertificateAuthorityUpdatePayload)
	if err != nil {
		return &updateCertificateAuthorityResponse{Err: err}, nil
	}

	return &updateCertificateAuthorityResponse{}, nil
}

const caEditErrPrefix = "Couldn't edit certificate authority. "

func (svc *Service) UpdateCertificateAuthority(ctx context.Context, id uint, payload fleet.CertificateAuthorityUpdatePayload) error {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionWrite); err != nil {
		return err
	}
	if err := payload.ValidatePayload(caEditErrPrefix); err != nil {
		return err
	}

	existing, err := svc.ds.GetCertificateAuthorityByID(ctx, id, true)
	if err != nil {
		return err
	}

	payloadType, groupKey := caUpdatePayloadType(payload)
	if string(payloadType) != existing.Type {
		return &fleet.BadRequestError{Message: "The certificate authority type cannot be changed."}
	}

	candidate, partial, verifyNeeded, err := applyCAUpdate(existing, payload)
	if err != nil {
		return err
	}
	if candidate == nil {
		return nil // no changes
	}

	if field, reason := validateCALocal(candidate, groupKey); reason != "" {
		if field == "" {
			field = fmt.Sprintf("certificate_authorities.%s", groupKey)
		} else {
			field = fmt.Sprintf("certificate_authorities.%s.%s", groupKey, field)
		}
		return fleet.NewInvalidArgumentError(field, caEditErrPrefix+reason)
	}

	if verifyNeeded {
		if err := svc.verifyCAExternal(ctx, candidate, groupKey); err != nil {
			return &fleet.BadRequestError{
				Message: fmt.Sprintf("certificate_authorities.%s: %v", groupKey, err),
			}
		}
	}

	if err := svc.ds.UpdateCertificateAuthorityByID(ctx, id, partial); err != nil {
		var existsErr fleet.AlreadyExistsError
		if errors.As(err, &existsErr) {
			if fleet.CAType(existing.Type) == fleet.CATypeNDESSCEPProxy {
				return &fleet.ConflictError{Message: existsErr.Error()}
			}
			return newCANameConflictError(caEditErrPrefix, ptr.ValOrZero(candidate.Name))
		}
		return err
	}

	if activity := caEditedActivity(candidate.Type, ptr.ValOrZero(candidate.Name)); activity != nil {
		if err := svc.NewActivity(ctx, authz.UserFromContext(ctx), activity); err != nil {
			return ctxerr.Wrap(ctx, err, "creating activity for edited certificate authority")
		}
	}
	return nil
}

type requestCertificateRequest struct {
	fleet.RequestCertificatePayload
}

type requestCertificateResponse struct {
	Certificate string `json:"certificate"`
	Err         error  `json:"error,omitempty"`
}

func (r requestCertificateResponse) Error() error { return r.Err }

func requestCertificateEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*requestCertificateRequest)

	certificate, err := svc.RequestCertificate(ctx, req.RequestCertificatePayload)
	if err != nil {
		return requestCertificateResponse{Err: err}, nil
	}

	return requestCertificateResponse{Certificate: *certificate}, nil
}

func (svc *Service) RequestCertificate(ctx context.Context, p fleet.RequestCertificatePayload) (*string, error) {
	if err := svc.authz.Authorize(ctx, &p, fleet.ActionWrite); err != nil {
		return nil, err
	}

	if _, err := p.IdPCredentialsProvided(); err != nil {
		return nil, err
	}

	csr, err := parseRequestCertificateCSR(p.CSR)
	if err != nil {
		return nil, fleet.NewInvalidArgumentError("csr", err.Error())
	}

	ca, err := svc.ds.GetCertificateAuthorityByID(ctx, p.ID, true)
	if err != nil {
		return nil, err
	}

	var cert *x509.Certificate
	switch fleet.CAType(ca.Type) {
	case fleet.CATypeGoogleCAS:
		if svc.googleCASService == nil {
			return nil, &fleet.BadRequestError{Message: "Google CAS certificate authority is not configured."}
		}
		cfg, err := ca.GoogleCASCA()
		if err != nil {
			return nil, err
		}
		cert, err = svc.googleCASService.IssueCertificate(ctx, cfg, csr)
		if err != nil {
			return nil, err
		}
	case fleet.CATypeCustomESTProxy, fleet.CATypeHydrant, fleet.CATypeSmallstep, fleet.CATypeCustomSCEPProxy:
		if svc.estCAService == nil {
			return nil, &fleet.BadRequestError{Message: "EST certificate authority is not configured."}
		}
		if fleet.CAType(ca.Type) == fleet.CATypeCustomESTProxy || fleet.CAType(ca.Type) == fleet.CATypeHydrant {
			cfg, err := ca.ESTProxyCA()
			if err != nil {
				return nil, err
			}
			encoded := base64.StdEncoding.EncodeToString(csr.Raw)
			estCert, err := svc.estCAService.GetCertificate(ctx, cfg, encoded)
			if err != nil {
				return nil, err
			}
			block, _ := pem.Decode(estCert.Certificate)
			if block == nil {
				return nil, errors.New("EST certificate authority returned an invalid certificate")
			}
			cert, err = x509.ParseCertificate(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parsing EST certificate: %w", err)
			}
		} else {
			return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Requesting certificates from %s certificate authorities is not supported.", ca.Type)}
		}
	default:
		return nil, &fleet.BadRequestError{Message: fmt.Sprintf("Requesting certificates from %s certificate authorities is not supported.", ca.Type)}
	}

	var out string
	if p.ReturnPEMCertificate {
		out = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	} else {
		der, err := pkcs7.DegenerateCertificate(cert.Raw)
		if err != nil {
			return nil, fmt.Errorf("encoding certificate as PKCS#7: %w", err)
		}
		out = string(pem.EncodeToMemory(&pem.Block{Type: "PKCS7", Bytes: der}))
	}
	return &out, nil
}

type batchApplyCertificateAuthoritiesRequest struct {
	CertificateAuthorities fleet.GroupedCertificateAuthorities `json:"certificate_authorities"`
	DryRun                 bool                                `json:"dry_run"`
	SkipDeletes            bool                                `json:"skip_deletes"`
}

type batchApplyCertificateAuthoritiesResponse struct {
	fleet.CertificateAuthorityChanges
	Err error `json:"error,omitempty"`
}

func (r batchApplyCertificateAuthoritiesResponse) Error() error { return r.Err }

func batchApplyCertificateAuthoritiesEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*batchApplyCertificateAuthoritiesRequest)

	changes, err := svc.BatchApplyCertificateAuthorities(ctx, req.CertificateAuthorities, fleet.BatchApplyCertificateAuthoritiesOpts{
		DryRun:      req.DryRun,
		ViaGitOps:   true,
		SkipDeletes: req.SkipDeletes,
	})
	if err != nil {
		return &batchApplyCertificateAuthoritiesResponse{Err: err}, nil
	}

	return &batchApplyCertificateAuthoritiesResponse{CertificateAuthorityChanges: changes}, nil
}

func (svc *Service) BatchApplyCertificateAuthorities(ctx context.Context, incoming fleet.GroupedCertificateAuthorities, opts fleet.BatchApplyCertificateAuthoritiesOpts) (fleet.CertificateAuthorityChanges, error) {
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, fleet.ActionWrite); err != nil {
		return fleet.CertificateAuthorityChanges{}, err
	}

	existing, err := svc.ds.GetAllCertificateAuthorities(ctx, true)
	if err != nil {
		return fleet.CertificateAuthorityChanges{}, ctxerr.Wrap(ctx, err, "getting certificate authorities")
	}

	desired, err := groupedCAToDesired(incoming)
	if err != nil {
		return fleet.CertificateAuthorityChanges{}, err
	}

	existingByKey := make(map[string]*fleet.CertificateAuthority, len(existing))
	for _, ca := range existing {
		if ca.Name == nil {
			continue
		}
		existingByKey[ca.Type+"|"+strings.ToLower(*ca.Name)] = ca
	}

	// Validate names and detect duplicates within the incoming spec (ignoring case, across all CA types).
	seenNames := make(map[string]*desiredCA, len(desired))
	for _, d := range desired {
		if d.groupKey == groupKeyNDES {
			continue
		}
		name := ptr.ValOrZero(d.ca.Name)
		if reason := validateCANameReason(name); reason != "" {
			field := fmt.Sprintf("certificate_authorities.%s.name", d.groupKey)
			return fleet.CertificateAuthorityChanges{}, fleet.NewInvalidArgumentError(field, fmt.Sprintf("%s: %s", field, reason))
		}
		lower := strings.ToLower(name)
		if _, ok := seenNames[lower]; ok {
			field := fmt.Sprintf("certificate_authorities.%s", d.groupKey)
			return fleet.CertificateAuthorityChanges{}, fleet.NewInvalidArgumentError(field,
				fmt.Sprintf("%s: %q name is already used by another certificate authority. Please choose a different name and try again.", field, name))
		}
		seenNames[lower] = d
	}

	// Merge stored secrets for unchanged credentials, then validate locally.
	for _, d := range desired {
		name := ptr.ValOrZero(d.ca.Name)
		d.existing = existingByKey[d.ca.Type+"|"+strings.ToLower(name)]
		if d.existing != nil {
			mergeCAStoredSecrets(d.ca, d.existing)
		}
		if suffix, reason := validateCALocal(d.ca, d.groupKey); reason != "" {
			field := fmt.Sprintf("certificate_authorities.%s", d.groupKey)
			if suffix == "name" {
				field += ".name"
			}
			return fleet.CertificateAuthorityChanges{}, fleet.NewInvalidArgumentError(field, fmt.Sprintf("%s: %s", field, reason))
		}
	}

	var adds, updates, deletes []*fleet.CertificateAuthority
	desiredByName := make(map[string]*desiredCA, len(desired))
	for _, d := range desired {
		desiredByName[strings.ToLower(ptr.ValOrZero(d.ca.Name))] = d
	}
	matchedExisting := make(map[*fleet.CertificateAuthority]bool, len(desired))

	for _, d := range desired {
		if d.existing == nil {
			adds = append(adds, d.ca)
			continue
		}
		matchedExisting[d.existing] = true
		if !caConfigEqual(d.existing, d.ca) {
			updates = append(updates, d.ca)
		}
	}

	for _, ex := range existing {
		if matchedExisting[ex] {
			continue
		}
		nameReused := false
		if ex.Name != nil {
			if d, ok := desiredByName[strings.ToLower(*ex.Name)]; ok && d.ca.Type != ex.Type {
				nameReused = true
			}
		}
		if !opts.SkipDeletes || nameReused {
			deletes = append(deletes, ex)
		}
	}

	// Validate additions and changed updates against the external CA.
	for _, ca := range adds {
		if err := svc.verifyCAForBatch(ctx, ca, groupKeyForCAType(ca.Type)); err != nil {
			return fleet.CertificateAuthorityChanges{}, err
		}
	}
	for _, ca := range updates {
		if err := svc.verifyCAForBatch(ctx, ca, groupKeyForCAType(ca.Type)); err != nil {
			return fleet.CertificateAuthorityChanges{}, err
		}
	}

	ops := fleet.CertificateAuthoritiesBatchOperations{
		Add:                        adds,
		Update:                     updates,
		Delete:                     deletes,
		DeleteCertificateTemplates: !opts.DryRun && !opts.SkipDeletes && len(deletes) > 0,
	}

	if !opts.DryRun && (len(adds) > 0 || len(updates) > 0 || len(deletes) > 0) {
		if _, err := svc.ds.BatchApplyCertificateAuthorities(ctx, ops); err != nil {
			var existsErr fleet.AlreadyExistsError
			if errors.As(err, &existsErr) {
				return fleet.CertificateAuthorityChanges{}, fleet.NewInvalidArgumentError("name",
					fmt.Sprintf("name is already used by another certificate authority: %v", existsErr))
			}
			return fleet.CertificateAuthorityChanges{}, err
		}

		user := authz.UserFromContext(ctx)
		for _, ca := range adds {
			if activity := caAddedActivity(ca.Type, ptr.ValOrZero(ca.Name)); activity != nil {
				if err := svc.NewActivity(ctx, user, activity); err != nil {
					return fleet.CertificateAuthorityChanges{}, ctxerr.Wrap(ctx, err, "creating activity for added certificate authority")
				}
			}
		}
		for _, ca := range updates {
			if activity := caEditedActivity(ca.Type, ptr.ValOrZero(ca.Name)); activity != nil {
				if err := svc.NewActivity(ctx, user, activity); err != nil {
					return fleet.CertificateAuthorityChanges{}, ctxerr.Wrap(ctx, err, "creating activity for edited certificate authority")
				}
			}
		}
		for _, ca := range deletes {
			if activity := caDeletedActivity(ca.Type, ptr.ValOrZero(ca.Name)); activity != nil {
				if err := svc.NewActivity(ctx, user, activity); err != nil {
					return fleet.CertificateAuthorityChanges{}, ctxerr.Wrap(ctx, err, "creating activity for deleted certificate authority")
				}
			}
		}
	}

	return ops.Changes(), nil
}

type getCertificateAuthoritiesSpecRequest struct {
	IncludeSecrets bool `query:"include_secrets,optional"`
}

type getCertificateAuthoritiesSpecResponse struct {
	CertificateAuthorities *fleet.GroupedCertificateAuthorities `json:"certificate_authorities"`
	Err                    error                                `json:"error,omitempty"`
}

func (r getCertificateAuthoritiesSpecResponse) Error() error { return r.Err }

func getCertificateAuthoritiesSpecEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*getCertificateAuthoritiesSpecRequest)

	certificateAuthorities, err := svc.GetGroupedCertificateAuthorities(ctx, req.IncludeSecrets)
	if err != nil {
		return &getCertificateAuthoritiesSpecResponse{Err: err}, nil
	}

	return &getCertificateAuthoritiesSpecResponse{CertificateAuthorities: certificateAuthorities}, nil
}

func (svc *Service) GetGroupedCertificateAuthorities(ctx context.Context, includeSecrets bool) (*fleet.GroupedCertificateAuthorities, error) {
	action := fleet.ActionRead
	if includeSecrets {
		action = fleet.ActionReadSecrets
	}
	if err := svc.authz.Authorize(ctx, &fleet.CertificateAuthority{}, action); err != nil {
		return nil, err
	}

	return svc.ds.GetGroupedCertificateAuthorities(ctx, includeSecrets)
}

////////////////////////////////////////////////////////////////////////////////
// Certificate authority helpers
////////////////////////////////////////////////////////////////////////////////

const (
	groupKeyDigiCert   = "digicert"
	groupKeyNDES       = "ndes_scep_proxy"
	groupKeyCustomSCEP = "custom_scep_proxy"
	groupKeyHydrant    = "hydrant"
	groupKeyCustomEST  = "custom_est_proxy"
	groupKeySmallstep  = "smallstep"
	groupKeyEJBCA      = "ejbca"
	groupKeyGoogleCAS  = "google_cas"
	caMaxNameLength    = 255
)

var caNameRegex = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)

type desiredCA struct {
	ca       *fleet.CertificateAuthority
	groupKey string
	existing *fleet.CertificateAuthority
}

func groupKeyForCAType(caType string) string {
	switch fleet.CAType(caType) {
	case fleet.CATypeDigiCert:
		return groupKeyDigiCert
	case fleet.CATypeNDESSCEPProxy:
		return groupKeyNDES
	case fleet.CATypeCustomSCEPProxy:
		return groupKeyCustomSCEP
	case fleet.CATypeHydrant:
		return groupKeyHydrant
	case fleet.CATypeCustomESTProxy:
		return groupKeyCustomEST
	case fleet.CATypeSmallstep:
		return groupKeySmallstep
	case fleet.CATypeEJBCA:
		return groupKeyEJBCA
	case fleet.CATypeGoogleCAS:
		return groupKeyGoogleCAS
	default:
		return caType
	}
}

func caUpdatePayloadType(p fleet.CertificateAuthorityUpdatePayload) (fleet.CAType, string) {
	switch {
	case p.DigiCertCAUpdatePayload != nil:
		return fleet.CATypeDigiCert, groupKeyDigiCert
	case p.NDESSCEPProxyCAUpdatePayload != nil:
		return fleet.CATypeNDESSCEPProxy, groupKeyNDES
	case p.CustomSCEPProxyCAUpdatePayload != nil:
		return fleet.CATypeCustomSCEPProxy, groupKeyCustomSCEP
	case p.HydrantCAUpdatePayload != nil:
		return fleet.CATypeHydrant, groupKeyHydrant
	case p.CustomESTCAUpdatePayload != nil:
		return fleet.CATypeCustomESTProxy, groupKeyCustomEST
	case p.SmallstepSCEPProxyCAUpdatePayload != nil:
		return fleet.CATypeSmallstep, groupKeySmallstep
	case p.EJBCAUpdatePayload != nil:
		return fleet.CATypeEJBCA, groupKeyEJBCA
	case p.GoogleCASCAUpdatePayload != nil:
		return fleet.CATypeGoogleCAS, groupKeyGoogleCAS
	}
	return "", ""
}

func newCANameConflictError(prefix, name string) error {
	return fleet.NewInvalidArgumentError("name",
		fmt.Sprintf("%s%q name is already used by another certificate authority. Please choose a different name and try again.", prefix, name),
	).WithStatus(http.StatusConflict)
}

func validateCANameReason(name string) string {
	name = strings.TrimSpace(name)
	switch {
	case name == "":
		return "name cannot be empty"
	case strings.EqualFold(name, "NDES"):
		return "CA name cannot be NDES"
	case len(name) > caMaxNameLength:
		return fmt.Sprintf("CA name cannot be longer than %d characters", caMaxNameLength)
	case !caNameRegex.MatchString(name):
		return "Only letters, numbers and underscores allowed in the certificate authority name"
	}
	return ""
}

func validateCAURLReason(raw, label string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Sprintf("Invalid %s URL", label)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Sprintf("Invalid %s URL", label)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "URL scheme must be https or http"
	}
	return ""
}

func validateCAFleetVars(values []string, supported []fleet.FleetVarName) string {
	for _, value := range values {
		names := variables.Find(value)
		if len(names) == 0 {
			continue
		}
		if err := fleet.FindRemovedFleetVariable(names...); err != nil {
			return err.Error()
		}
		for _, name := range names {
			if !slices.Contains(supported, fleet.FleetVarName(name)) {
				return fmt.Sprintf("FLEET_VAR_%s is not allowed in certificate authority fields.", name)
			}
		}
	}
	return ""
}

// validateCALocal validates the CA's fields without contacting the external CA.
// It returns the field suffix ("name" for name errors, otherwise empty) and a
// human-readable reason, or empty strings when valid.
func validateCALocal(ca *fleet.CertificateAuthority, groupKey string) (string, string) {
	switch fleet.CAType(ca.Type) {
	case fleet.CATypeDigiCert:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "DigiCert"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.APIToken)) == "" || ptr.ValOrZero(ca.APIToken) == fleet.MaskedPassword {
			return "", "Invalid API token. Please correct and try again."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.ProfileID)) == "" {
			return "", "Profile ID cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.CertificateCommonName)) == "" {
			return "", "Common Name (CN) cannot be empty"
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.CertificateSeatID)) == "" {
			return "", "Seat ID cannot be empty"
		}
		var upns []string
		if ca.CertificateUserPrincipalNames != nil {
			upns = *ca.CertificateUserPrincipalNames
		}
		if len(upns) > 1 {
			return "", "only one item can be added to certificate_user_principal_names"
		}
		for _, upn := range upns {
			if strings.TrimSpace(upn) == "" {
				return "", "certificate_user_principal_name cannot be empty if specified"
			}
		}
		values := append([]string{
			ptr.ValOrZero(ca.CertificateCommonName),
			ptr.ValOrZero(ca.CertificateSeatID),
		}, upns...)
		if reason := validateCAFleetVars(values, fleet.FleetVarsSupportedInDigiCert); reason != "" {
			return "", reason
		}

	case fleet.CATypeNDESSCEPProxy:
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "NDES SCEP"); reason != "" {
			return "", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.AdminURL), "NDES SCEP admin"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.Username)) == "" {
			return "", "NDES SCEP username cannot be empty."
		}
		if p := ptr.ValOrZero(ca.Password); strings.TrimSpace(p) == "" || p == fleet.MaskedPassword {
			return "", "NDES SCEP password cannot be empty."
		}

	case fleet.CATypeCustomSCEPProxy:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "SCEP"); reason != "" {
			return "", reason
		}
		if c := ptr.ValOrZero(ca.Challenge); strings.TrimSpace(c) == "" || c == fleet.MaskedPassword {
			return "", "Custom SCEP Proxy challenge cannot be empty"
		}

	case fleet.CATypeSmallstep:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "Smallstep SCEP"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.Username)) == "" {
			return "", "Smallstep username cannot be empty"
		}
		if p := ptr.ValOrZero(ca.Password); strings.TrimSpace(p) == "" || p == fleet.MaskedPassword {
			return "", "Smallstep password cannot be empty"
		}

	case fleet.CATypeHydrant:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "Hydrant"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.ClientID)) == "" {
			return "", "Client ID cannot be empty."
		}
		if s := ptr.ValOrZero(ca.ClientSecret); strings.TrimSpace(s) == "" || s == fleet.MaskedPassword {
			return "", "Client secret cannot be empty."
		}

	case fleet.CATypeCustomESTProxy:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "EST"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.Username)) == "" {
			return "", "Username cannot be empty."
		}
		if p := ptr.ValOrZero(ca.Password); strings.TrimSpace(p) == "" || p == fleet.MaskedPassword {
			return "", "Password cannot be empty."
		}

	case fleet.CATypeEJBCA:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if reason := validateCAURLReason(ptr.ValOrZero(ca.URL), "EJBCA"); reason != "" {
			return "", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.EJBCACAName)) == "" {
			return "", "Certificate authority name cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.EJBCACertificateProfileName)) == "" {
			return "", "Certificate profile name cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.EJBCAEndEntityProfileName)) == "" {
			return "", "End entity profile name cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.CertificateCommonName)) == "" {
			return "", "Common Name (CN) cannot be empty"
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.MTLSCertPEM)) == "" || strings.TrimSpace(ptr.ValOrZero(ca.MTLSKeyPEM)) == "" {
			return "", "A client certificate and password are required."
		}
		var upns []string
		if ca.CertificateUserPrincipalNames != nil {
			upns = *ca.CertificateUserPrincipalNames
		}
		if len(upns) > 1 {
			return "", "only one item can be added to certificate_user_principal_names"
		}
		for _, upn := range upns {
			if strings.TrimSpace(upn) == "" {
				return "", "certificate_user_principal_name cannot be empty if specified"
			}
		}
		values := append([]string{
			ptr.ValOrZero(ca.CertificateCommonName),
			ptr.ValOrZero(ca.EJBCAUsernameTemplate),
		}, upns...)
		if reason := validateCAFleetVars(values, fleet.FleetVarsSupportedInEJBCA); reason != "" {
			return "", reason
		}

	case fleet.CATypeGoogleCAS:
		if reason := validateCANameReason(ptr.ValOrZero(ca.Name)); reason != "" {
			return "name", reason
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.GoogleCASProject)) == "" {
			return "", "The project ID cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.GoogleCASLocation)) == "" {
			return "", "The location cannot be empty."
		}
		if strings.TrimSpace(ptr.ValOrZero(ca.GoogleCASCAPool)) == "" {
			return "", "The CA pool cannot be empty."
		}
		if strings.Contains(ptr.ValOrZero(ca.GoogleCASCAPool), "/") {
			return "", "The CA pool can only contain letters, numbers, hyphens, and underscores."
		}
		key := strings.TrimSpace(ptr.ValOrZero(ca.GoogleCASAPIKeyJSON))
		if key == "" || key == fleet.MaskedPassword {
			return "", "The service account key must be a JSON object."
		}
		var keyObj map[string]any
		if err := json.Unmarshal([]byte(key), &keyObj); err != nil || keyObj == nil {
			return "", "The service account key must be a JSON object."
		}
	}

	return "", ""
}

func (svc *Service) verifyCAExternal(ctx context.Context, ca *fleet.CertificateAuthority, groupKey string) error {
	switch fleet.CAType(ca.Type) {
	case fleet.CATypeDigiCert:
		if svc.digiCertService == nil {
			return nil
		}
		return svc.digiCertService.VerifyProfileID(ctx, digiCertFromCA(ca))
	case fleet.CATypeNDESSCEPProxy:
		if svc.scepConfigService == nil {
			return nil
		}
		if err := svc.scepConfigService.ValidateSCEPURL(ctx, ptr.ValOrZero(ca.URL)); err != nil {
			return err
		}
		return svc.scepConfigService.ValidateNDESSCEPAdminURL(ctx, ndesFromCA(ca))
	case fleet.CATypeCustomSCEPProxy:
		if svc.scepConfigService == nil {
			return nil
		}
		return svc.scepConfigService.ValidateSCEPURL(ctx, ptr.ValOrZero(ca.URL))
	case fleet.CATypeSmallstep:
		if svc.scepConfigService == nil {
			return nil
		}
		if err := svc.scepConfigService.ValidateSCEPURL(ctx, ptr.ValOrZero(ca.URL)); err != nil {
			return err
		}
		return svc.scepConfigService.ValidateSmallstepChallengeURL(ctx, smallstepFromCA(ca))
	case fleet.CATypeHydrant, fleet.CATypeCustomESTProxy:
		if svc.estCAService == nil {
			return nil
		}
		cfg, err := ca.ESTProxyCA()
		if err != nil {
			return err
		}
		return svc.estCAService.ValidateESTURL(ctx, cfg)
	case fleet.CATypeEJBCA:
		if svc.ejbcaService == nil {
			return nil
		}
		return svc.ejbcaService.VerifyConnection(ctx, ca.EJBCA())
	case fleet.CATypeGoogleCAS:
		if svc.googleCASService == nil {
			return nil
		}
		cfg, err := ca.GoogleCASCA()
		if err != nil {
			return err
		}
		return svc.googleCASService.VerifyCAPool(ctx, cfg)
	}
	return nil
}

func (svc *Service) verifyCAForBatch(ctx context.Context, ca *fleet.CertificateAuthority, groupKey string) error {
	if err := svc.verifyCAExternal(ctx, ca, groupKey); err != nil {
		return &fleet.BadRequestError{
			Message: fmt.Sprintf("certificate_authorities.%s: %v", groupKey, err),
		}
	}
	return nil
}

func certificateAuthorityFromPayload(p fleet.CertificateAuthorityPayload) (*fleet.CertificateAuthority, string, error) {
	count := 0
	for _, set := range []bool{
		p.DigiCert != nil, p.NDESSCEPProxy != nil, p.CustomSCEPProxy != nil, p.Hydrant != nil,
		p.CustomESTProxy != nil, p.Smallstep != nil, p.EJBCA != nil, p.GoogleCAS != nil,
	} {
		if set {
			count++
		}
	}
	if count == 0 {
		return nil, "", &fleet.BadRequestError{Message: "A certificate authority must be specified."}
	}
	if count > 1 {
		return nil, "", &fleet.BadRequestError{Message: "Only one certificate authority can be specified at a time."}
	}

	switch {
	case p.DigiCert != nil:
		c := *p.DigiCert
		c.Preprocess()
		return digiCertCAToCA(c), groupKeyDigiCert, nil
	case p.NDESSCEPProxy != nil:
		c := *p.NDESSCEPProxy
		c.Preprocess()
		return ndesCAToCA(c), groupKeyNDES, nil
	case p.CustomSCEPProxy != nil:
		c := *p.CustomSCEPProxy
		c.Preprocess()
		return customSCEPCAToCA(c), groupKeyCustomSCEP, nil
	case p.Hydrant != nil:
		c := *p.Hydrant
		c.Preprocess()
		return hydrantCAToCA(c), groupKeyHydrant, nil
	case p.CustomESTProxy != nil:
		c := *p.CustomESTProxy
		c.Preprocess()
		return estCAToCA(c), groupKeyCustomEST, nil
	case p.Smallstep != nil:
		c := *p.Smallstep
		c.Preprocess()
		return smallstepCAToCA(c), groupKeySmallstep, nil
	case p.EJBCA != nil:
		c := *p.EJBCA
		c.Preprocess()
		ca, err := ejbcaSpecToCA(c)
		if err != nil {
			return nil, "", fleet.NewInvalidArgumentError("certificate_authorities.ejbca", "certificate_authorities.ejbca: "+err.Error())
		}
		return ca, groupKeyEJBCA, nil
	case p.GoogleCAS != nil:
		c := *p.GoogleCAS
		c.Preprocess()
		return googleCASCAToCA(c), groupKeyGoogleCAS, nil
	}
	return nil, "", &fleet.BadRequestError{Message: "A certificate authority must be specified."}
}

func groupedCAToDesired(in fleet.GroupedCertificateAuthorities) ([]*desiredCA, error) {
	var out []*desiredCA
	add := func(ca *fleet.CertificateAuthority, key string) {
		out = append(out, &desiredCA{ca: ca, groupKey: key})
	}
	if in.NDESSCEP != nil {
		c := *in.NDESSCEP
		c.Preprocess()
		if c.URL != "" || c.AdminURL != "" || c.Username != "" || c.Password != "" {
			add(ndesCAToCA(c), groupKeyNDES)
		}
	}
	for _, spec := range in.DigiCert {
		c := spec
		c.Preprocess()
		add(digiCertCAToCA(c), groupKeyDigiCert)
	}
	for _, spec := range in.CustomScepProxy {
		c := spec
		c.Preprocess()
		add(customSCEPCAToCA(c), groupKeyCustomSCEP)
	}
	for _, spec := range in.Hydrant {
		c := spec
		c.Preprocess()
		add(hydrantCAToCA(c), groupKeyHydrant)
	}
	for _, spec := range in.EST {
		c := spec
		c.Preprocess()
		add(estCAToCA(c), groupKeyCustomEST)
	}
	for _, spec := range in.Smallstep {
		c := spec
		c.Preprocess()
		add(smallstepCAToCA(c), groupKeySmallstep)
	}
	for _, spec := range in.EJBCA {
		c := spec
		c.Preprocess()
		ca, err := ejbcaSpecToCA(c)
		if err != nil {
			field := "certificate_authorities.ejbca"
			return nil, fleet.NewInvalidArgumentError(field, fmt.Sprintf("%s: %v", field, err))
		}
		add(ca, groupKeyEJBCA)
	}
	for _, spec := range in.GoogleCAS {
		c := spec
		c.Preprocess()
		add(googleCASCAToCA(c), groupKeyGoogleCAS)
	}
	return out, nil
}

func strPtrIfNonNil(s *string) *string {
	if s == nil {
		return nil
	}
	v := *s
	return &v
}

func digiCertCAToCA(c fleet.DigiCertCA) *fleet.CertificateAuthority {
	upns := c.CertificateUserPrincipalNames
	if upns == nil {
		upns = []string{}
	}
	return &fleet.CertificateAuthority{
		Type:                          string(fleet.CATypeDigiCert),
		Name:                          ptr.String(c.Name),
		URL:                           ptr.String(c.URL),
		APIToken:                      ptr.String(c.APIToken),
		ProfileID:                     ptr.String(c.ProfileID),
		CertificateCommonName:         ptr.String(c.CertificateCommonName),
		CertificateUserPrincipalNames: &upns,
		CertificateSeatID:             ptr.String(c.CertificateSeatID),
	}
}

func ndesCAToCA(c fleet.NDESSCEPProxyCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:     string(fleet.CATypeNDESSCEPProxy),
		Name:     ptr.String("NDES"),
		URL:      ptr.String(c.URL),
		AdminURL: ptr.String(c.AdminURL),
		Username: ptr.String(c.Username),
		Password: ptr.String(c.Password),
	}
}

func customSCEPCAToCA(c fleet.CustomSCEPProxyCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:      string(fleet.CATypeCustomSCEPProxy),
		Name:      ptr.String(c.Name),
		URL:       ptr.String(c.URL),
		Challenge: ptr.String(c.Challenge),
	}
}

func hydrantCAToCA(c fleet.HydrantCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:         string(fleet.CATypeHydrant),
		Name:         ptr.String(c.Name),
		URL:          ptr.String(c.URL),
		ClientID:     ptr.String(c.ClientID),
		ClientSecret: ptr.String(c.ClientSecret),
	}
}

func estCAToCA(c fleet.ESTProxyCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:     string(fleet.CATypeCustomESTProxy),
		Name:     ptr.String(c.Name),
		URL:      ptr.String(c.URL),
		Username: ptr.String(c.Username),
		Password: ptr.String(c.Password),
	}
}

func smallstepCAToCA(c fleet.SmallstepSCEPProxyCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:         string(fleet.CATypeSmallstep),
		Name:         ptr.String(c.Name),
		URL:          ptr.String(c.URL),
		ChallengeURL: ptr.String(c.ChallengeURL),
		Username:     ptr.String(c.Username),
		Password:     ptr.String(c.Password),
	}
}

func googleCASCAToCA(c fleet.GoogleCASCA) *fleet.CertificateAuthority {
	return &fleet.CertificateAuthority{
		Type:                string(fleet.CATypeGoogleCAS),
		Name:                ptr.String(c.Name),
		URL:                 ptr.String(""),
		GoogleCASProject:    ptr.String(c.Project),
		GoogleCASLocation:   ptr.String(c.Location),
		GoogleCASCAPool:     ptr.String(c.CAPool),
		GoogleCASAPIKeyJSON: ptr.String(string(c.APIKeyJSON)),
	}
}

func ejbcaSpecToCA(c fleet.EJBCA) (*fleet.CertificateAuthority, error) {
	if c.ClientP12 != "" && c.ClientP12 != fleet.MaskedPassword {
		certPEM, keyPEM, err := parseEJBCAP12(c.ClientP12, c.Password)
		if err != nil {
			return nil, err
		}
		c.MTLSCertPEM = certPEM
		c.MTLSKeyPEM = keyPEM
	}
	return c.CertificateAuthority(), nil
}

func parseEJBCAP12(clientP12, password string) (certPEM, keyPEM string, err error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(clientP12))
	if err != nil {
		return "", "", fmt.Errorf("client_p12 is not valid base64: %w", err)
	}
	key, cert, caCerts, err := pkcs12.DecodeChain(der, password)
	if err != nil {
		return "", "", fmt.Errorf("couldn't decode client_p12 with the given password: %w", err)
	}
	if cert == nil {
		return "", "", errors.New("client_p12 does not contain a certificate")
	}
	if !time.Now().Before(cert.NotAfter) {
		return "", "", fmt.Errorf("The client certificate in client_p12 is expired (expired on %s).", cert.NotAfter.Format(time.RFC3339))
	}
	var certBuf bytes.Buffer
	if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
		return "", "", err
	}
	for _, caCert := range caCerts {
		if err := pem.Encode(&certBuf, &pem.Block{Type: "CERTIFICATE", Bytes: caCert.Raw}); err != nil {
			return "", "", err
		}
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", fmt.Errorf("encoding client_p12 private key: %w", err)
	}
	var keyBuf bytes.Buffer
	if err := pem.Encode(&keyBuf, &pem.Block{Type: "PRIVATE KEY", Bytes: keyBytes}); err != nil {
		return "", "", err
	}
	return certBuf.String(), keyBuf.String(), nil
}

func digiCertFromCA(ca *fleet.CertificateAuthority) fleet.DigiCertCA {
	var upns []string
	if ca.CertificateUserPrincipalNames != nil {
		upns = *ca.CertificateUserPrincipalNames
	}
	return fleet.DigiCertCA{
		ID:                            ca.ID,
		Name:                          ptr.ValOrZero(ca.Name),
		URL:                           ptr.ValOrZero(ca.URL),
		APIToken:                      ptr.ValOrZero(ca.APIToken),
		ProfileID:                     ptr.ValOrZero(ca.ProfileID),
		CertificateCommonName:         ptr.ValOrZero(ca.CertificateCommonName),
		CertificateUserPrincipalNames: upns,
		CertificateSeatID:             ptr.ValOrZero(ca.CertificateSeatID),
	}
}

func ndesFromCA(ca *fleet.CertificateAuthority) fleet.NDESSCEPProxyCA {
	return fleet.NDESSCEPProxyCA{
		ID:       ca.ID,
		URL:      ptr.ValOrZero(ca.URL),
		AdminURL: ptr.ValOrZero(ca.AdminURL),
		Username: ptr.ValOrZero(ca.Username),
		Password: ptr.ValOrZero(ca.Password),
	}
}

func customSCEPFromCA(ca *fleet.CertificateAuthority) fleet.CustomSCEPProxyCA {
	return fleet.CustomSCEPProxyCA{
		ID:        ca.ID,
		Name:      ptr.ValOrZero(ca.Name),
		URL:       ptr.ValOrZero(ca.URL),
		Challenge: ptr.ValOrZero(ca.Challenge),
	}
}

func hydrantFromCA(ca *fleet.CertificateAuthority) fleet.HydrantCA {
	return fleet.HydrantCA{
		ID:           ca.ID,
		Name:         ptr.ValOrZero(ca.Name),
		URL:          ptr.ValOrZero(ca.URL),
		ClientID:     ptr.ValOrZero(ca.ClientID),
		ClientSecret: ptr.ValOrZero(ca.ClientSecret),
	}
}

func estFromCA(ca *fleet.CertificateAuthority) fleet.ESTProxyCA {
	return fleet.ESTProxyCA{
		ID:       ca.ID,
		Name:     ptr.ValOrZero(ca.Name),
		URL:      ptr.ValOrZero(ca.URL),
		Username: ptr.ValOrZero(ca.Username),
		Password: ptr.ValOrZero(ca.Password),
	}
}

func smallstepFromCA(ca *fleet.CertificateAuthority) fleet.SmallstepSCEPProxyCA {
	return fleet.SmallstepSCEPProxyCA{
		ID:           ca.ID,
		Name:         ptr.ValOrZero(ca.Name),
		URL:          ptr.ValOrZero(ca.URL),
		ChallengeURL: ptr.ValOrZero(ca.ChallengeURL),
		Username:     ptr.ValOrZero(ca.Username),
		Password:     ptr.ValOrZero(ca.Password),
	}
}

func caConfigEqual(a, b *fleet.CertificateAuthority) bool {
	if a.Type != b.Type {
		return false
	}
	if ptr.ValOrZero(a.Name) != ptr.ValOrZero(b.Name) {
		return false
	}
	switch fleet.CAType(a.Type) {
	case fleet.CATypeDigiCert:
		ac, bc := digiCertFromCA(a), digiCertFromCA(b)
		return ac.Equals(&bc)
	case fleet.CATypeNDESSCEPProxy:
		ac, bc := ndesFromCA(a), ndesFromCA(b)
		return ac.URL == bc.URL && ac.AdminURL == bc.AdminURL && ac.Username == bc.Username && ac.Password == bc.Password
	case fleet.CATypeCustomSCEPProxy:
		ac, bc := customSCEPFromCA(a), customSCEPFromCA(b)
		return ac.Equals(&bc)
	case fleet.CATypeHydrant:
		ac, bc := hydrantFromCA(a), hydrantFromCA(b)
		return ac.Equals(&bc)
	case fleet.CATypeCustomESTProxy:
		ac, bc := estFromCA(a), estFromCA(b)
		return ac.Equals(&bc)
	case fleet.CATypeSmallstep:
		ac, bc := smallstepFromCA(a), smallstepFromCA(b)
		return ac.Equals(&bc)
	case fleet.CATypeEJBCA:
		ac, bc := a.EJBCA(), b.EJBCA()
		return ac.Equals(&bc)
	case fleet.CATypeGoogleCAS:
		ac, errA := a.GoogleCASCA()
		bc, errB := b.GoogleCASCA()
		if errA != nil || errB != nil {
			return false
		}
		return ac.Equals(&bc)
	}
	return false
}

func mergeCAStoredSecrets(ca, existing *fleet.CertificateAuthority) {
	emptyOrMasked := func(s *string) bool {
		v := ptr.ValOrZero(s)
		return strings.TrimSpace(v) == "" || v == fleet.MaskedPassword
	}
	switch fleet.CAType(ca.Type) {
	case fleet.CATypeDigiCert:
		if emptyOrMasked(ca.APIToken) {
			ca.APIToken = strPtrIfNonNil(existing.APIToken)
		}
	case fleet.CATypeNDESSCEPProxy:
		if emptyOrMasked(ca.Password) {
			ca.Password = strPtrIfNonNil(existing.Password)
		}
	case fleet.CATypeCustomSCEPProxy:
		if emptyOrMasked(ca.Challenge) {
			ca.Challenge = strPtrIfNonNil(existing.Challenge)
		}
	case fleet.CATypeSmallstep:
		if emptyOrMasked(ca.Password) {
			ca.Password = strPtrIfNonNil(existing.Password)
		}
	case fleet.CATypeHydrant:
		if emptyOrMasked(ca.ClientSecret) {
			ca.ClientSecret = strPtrIfNonNil(existing.ClientSecret)
		}
	case fleet.CATypeCustomESTProxy:
		if emptyOrMasked(ca.Password) {
			ca.Password = strPtrIfNonNil(existing.Password)
		}
	case fleet.CATypeEJBCA:
		if strings.TrimSpace(ptr.ValOrZero(ca.MTLSCertPEM)) == "" || ca.MTLSCertPEM == nil {
			ca.MTLSCertPEM = strPtrIfNonNil(existing.MTLSCertPEM)
			ca.MTLSKeyPEM = strPtrIfNonNil(existing.MTLSKeyPEM)
		}
	case fleet.CATypeGoogleCAS:
		if emptyOrMasked(ca.GoogleCASAPIKeyJSON) {
			ca.GoogleCASAPIKeyJSON = strPtrIfNonNil(existing.GoogleCASAPIKeyJSON)
		}
	}
}

// applyCAUpdate applies a partial update payload to a copy of existing, returning
// the candidate config, the partial config to persist, and whether the external
// CA needs to be re-verified.
func applyCAUpdate(existing *fleet.CertificateAuthority, payload fleet.CertificateAuthorityUpdatePayload) (candidate, partial *fleet.CertificateAuthority, verifyNeeded bool, err error) {
	candidate = new(fleet.CertificateAuthority)
	*candidate = *existing
	partial = &fleet.CertificateAuthority{Type: existing.Type}
	dirty := false

	setStr := func(dst **string, existingVal *string, newVal *string, partialDst **string) bool {
		if newVal == nil {
			return false
		}
		if ptr.ValOrZero(existingVal) == *newVal {
			return false
		}
		*dst = ptr.String(*newVal)
		*partialDst = ptr.String(*newVal)
		return true
	}

	switch {
	case payload.DigiCertCAUpdatePayload != nil:
		u := payload.DigiCertCAUpdatePayload
		u.Preprocess()
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		tokenChanged := setStr(&candidate.APIToken, existing.APIToken, u.APIToken, &partial.APIToken)
		profileChanged := setStr(&candidate.ProfileID, existing.ProfileID, u.ProfileID, &partial.ProfileID)
		dirty = urlChanged || tokenChanged || profileChanged || dirty
		verifyNeeded = urlChanged || tokenChanged || profileChanged
		if setStr(&candidate.CertificateCommonName, existing.CertificateCommonName, u.CertificateCommonName, &partial.CertificateCommonName) {
			dirty = true
		}
		if setStr(&candidate.CertificateSeatID, existing.CertificateSeatID, u.CertificateSeatID, &partial.CertificateSeatID) {
			dirty = true
		}
		if u.CertificateUserPrincipalNames != nil {
			old := []string{}
			if existing.CertificateUserPrincipalNames != nil {
				old = *existing.CertificateUserPrincipalNames
			}
			if !slices.Equal(old, *u.CertificateUserPrincipalNames) {
				upns := slices.Clone(*u.CertificateUserPrincipalNames)
				candidate.CertificateUserPrincipalNames = &upns
				partial.CertificateUserPrincipalNames = &upns
				dirty = true
			}
		}

	case payload.NDESSCEPProxyCAUpdatePayload != nil:
		u := payload.NDESSCEPProxyCAUpdatePayload
		u.Preprocess()
		if u.Password != nil && *u.Password == fleet.MaskedPassword {
			return nil, nil, false, &fleet.BadRequestError{Message: "Invalid NDES SCEP password"}
		}
		if err := u.ValidateRelatedFields(caEditErrPrefix, "NDES"); err != nil {
			return nil, nil, false, err
		}
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		adminChanged := setStr(&candidate.AdminURL, existing.AdminURL, u.AdminURL, &partial.AdminURL)
		usernameChanged := setStr(&candidate.Username, existing.Username, u.Username, &partial.Username)
		passwordChanged := setStr(&candidate.Password, existing.Password, u.Password, &partial.Password)
		dirty = urlChanged || adminChanged || usernameChanged || passwordChanged
		// URL validation goes through ValidateSCEPURL; admin URL/username/password
		// authenticate against NDES together.
		verifyNeeded = dirty

	case payload.CustomSCEPProxyCAUpdatePayload != nil:
		u := payload.CustomSCEPProxyCAUpdatePayload
		u.Preprocess()
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		challengeChanged := setStr(&candidate.Challenge, existing.Challenge, u.Challenge, &partial.Challenge)
		dirty = urlChanged || challengeChanged || dirty
		verifyNeeded = urlChanged

	case payload.HydrantCAUpdatePayload != nil:
		u := payload.HydrantCAUpdatePayload
		u.Preprocess()
		if u.ClientSecret != nil && *u.ClientSecret == fleet.MaskedPassword {
			u.ClientSecret = nil
		}
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		idChanged := setStr(&candidate.ClientID, existing.ClientID, u.ClientID, &partial.ClientID)
		secretChanged := setStr(&candidate.ClientSecret, existing.ClientSecret, u.ClientSecret, &partial.ClientSecret)
		dirty = urlChanged || idChanged || secretChanged || dirty
		verifyNeeded = urlChanged

	case payload.CustomESTCAUpdatePayload != nil:
		u := payload.CustomESTCAUpdatePayload
		u.Preprocess()
		if u.Password != nil && *u.Password == fleet.MaskedPassword {
			u.Password = nil
		}
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		usernameChanged := setStr(&candidate.Username, existing.Username, u.Username, &partial.Username)
		passwordChanged := setStr(&candidate.Password, existing.Password, u.Password, &partial.Password)
		dirty = urlChanged || usernameChanged || passwordChanged || dirty
		verifyNeeded = urlChanged

	case payload.SmallstepSCEPProxyCAUpdatePayload != nil:
		u := payload.SmallstepSCEPProxyCAUpdatePayload
		u.Preprocess()
		if u.Password != nil && *u.Password == fleet.MaskedPassword {
			u.Password = nil
		}
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		challengeURLChanged := setStr(&candidate.ChallengeURL, existing.ChallengeURL, u.ChallengeURL, &partial.ChallengeURL)
		usernameChanged := setStr(&candidate.Username, existing.Username, u.Username, &partial.Username)
		passwordChanged := setStr(&candidate.Password, existing.Password, u.Password, &partial.Password)
		dirty = urlChanged || challengeURLChanged || usernameChanged || passwordChanged || dirty
		verifyNeeded = urlChanged || challengeURLChanged || usernameChanged || passwordChanged

	case payload.EJBCAUpdatePayload != nil:
		u := payload.EJBCAUpdatePayload
		u.Preprocess()
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		urlChanged := setStr(&candidate.URL, existing.URL, u.URL, &partial.URL)
		trustChanged := setStr(&candidate.TrustCABundlePEM, existing.TrustCABundlePEM, u.TrustCABundle, &partial.TrustCABundlePEM)
		caNameChanged := setStr(&candidate.EJBCACAName, existing.EJBCACAName, u.CertificateAuthorityName, &partial.EJBCACAName)
		certProfileChanged := setStr(&candidate.EJBCACertificateProfileName, existing.EJBCACertificateProfileName, u.CertificateProfileName, &partial.EJBCACertificateProfileName)
		endEntityChanged := setStr(&candidate.EJBCAEndEntityProfileName, existing.EJBCAEndEntityProfileName, u.EndEntityProfileName, &partial.EJBCAEndEntityProfileName)
		dirty = urlChanged || trustChanged || caNameChanged || certProfileChanged || endEntityChanged || dirty
		verifyNeeded = urlChanged || trustChanged || caNameChanged || certProfileChanged || endEntityChanged

		if setStr(&candidate.CertificateCommonName, existing.CertificateCommonName, u.CertificateCommonName, &partial.CertificateCommonName) {
			dirty = true
		}
		if setStr(&candidate.EJBCAUsernameTemplate, existing.EJBCAUsernameTemplate, u.UsernameTemplate, &partial.EJBCAUsernameTemplate) {
			dirty = true
		}
		if u.CertificateUserPrincipalNames != nil {
			old := []string{}
			if existing.CertificateUserPrincipalNames != nil {
				old = *existing.CertificateUserPrincipalNames
			}
			if !slices.Equal(old, *u.CertificateUserPrincipalNames) {
				upns := slices.Clone(*u.CertificateUserPrincipalNames)
				candidate.CertificateUserPrincipalNames = &upns
				partial.CertificateUserPrincipalNames = &upns
				dirty = true
			}
		}

		p12Changed := false
		if u.ClientP12 != nil && *u.ClientP12 != "" && *u.ClientP12 != fleet.MaskedPassword {
			password := ptr.ValOrZero(u.Password)
			if password == "" || password == fleet.MaskedPassword {
				if existing.Password != nil && password == fleet.MaskedPassword {
					password = *existing.Password
				}
			}
			certPEM, keyPEM, err := parseEJBCAP12(*u.ClientP12, password)
			if err != nil {
				return nil, nil, false, fleet.NewInvalidArgumentError("certificate_authorities.ejbca", caEditErrPrefix+err.Error())
			}
			candidate.MTLSCertPEM = &certPEM
			candidate.MTLSKeyPEM = &keyPEM
			partial.MTLSCertPEM = &certPEM
			partial.MTLSKeyPEM = &keyPEM
			p12Changed = true
			dirty = true
			verifyNeeded = true
		}
		_ = p12Changed

	case payload.GoogleCASCAUpdatePayload != nil:
		u := payload.GoogleCASCAUpdatePayload
		u.Preprocess()
		dirty = setStr(&candidate.Name, existing.Name, u.Name, &partial.Name) || dirty
		projectChanged := setStr(&candidate.GoogleCASProject, existing.GoogleCASProject, u.Project, &partial.GoogleCASProject)
		locationChanged := setStr(&candidate.GoogleCASLocation, existing.GoogleCASLocation, u.Location, &partial.GoogleCASLocation)
		poolChanged := setStr(&candidate.GoogleCASCAPool, existing.GoogleCASCAPool, u.CAPool, &partial.GoogleCASCAPool)
		keyChanged := false
		if u.APIKeyJSON != nil && string(*u.APIKeyJSON) != fleet.MaskedPassword && string(*u.APIKeyJSON) != "" {
			key := string(*u.APIKeyJSON)
			oldKey := ptr.ValOrZero(existing.GoogleCASAPIKeyJSON)
			oldGoogle := fleet.GoogleCASCA{APIKeyJSON: fleet.GoogleCASKeyJSON(oldKey)}
			newGoogle := fleet.GoogleCASCA{APIKeyJSON: fleet.GoogleCASKeyJSON(key)}
			if !oldGoogle.APIKeyJSON.Equals(newGoogle.APIKeyJSON) {
				candidate.GoogleCASAPIKeyJSON = &key
				partial.GoogleCASAPIKeyJSON = &key
				keyChanged = true
			}
		}
		dirty = projectChanged || locationChanged || poolChanged || keyChanged || dirty
		verifyNeeded = projectChanged || locationChanged || poolChanged || keyChanged
	}

	if !dirty {
		return nil, nil, false, nil
	}
	return candidate, partial, verifyNeeded, nil
}

func parseRequestCertificateCSR(raw string) (*x509.CertificateRequest, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("A certificate signing request is required.")
	}
	var der []byte
	if block, _ := pem.Decode([]byte(raw)); block != nil {
		der = block.Bytes
	} else if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
		der = decoded
	} else {
		der = []byte(raw)
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, fmt.Errorf("The certificate signing request is invalid: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("The certificate signing request signature is invalid: %w", err)
	}
	return csr, nil
}

func caAddedActivity(caType, name string) activity_api.ActivityDetails {
	switch fleet.CAType(caType) {
	case fleet.CATypeNDESSCEPProxy:
		return fleet.ActivityAddedNDESSCEPProxy{}
	case fleet.CATypeDigiCert:
		return fleet.ActivityAddedDigiCert{Name: name}
	case fleet.CATypeCustomSCEPProxy:
		return fleet.ActivityAddedCustomSCEPProxy{Name: name}
	case fleet.CATypeHydrant:
		return fleet.ActivityAddedHydrant{Name: name}
	case fleet.CATypeCustomESTProxy:
		return fleet.ActivityAddedCustomESTProxy{Name: name}
	case fleet.CATypeSmallstep:
		return fleet.ActivityAddedSmallstep{Name: name}
	case fleet.CATypeEJBCA:
		return fleet.ActivityAddedEJBCA{Name: name}
	case fleet.CATypeGoogleCAS:
		return fleet.ActivityAddedGoogleCAS{Name: name}
	}
	return nil
}

func caEditedActivity(caType, name string) activity_api.ActivityDetails {
	switch fleet.CAType(caType) {
	case fleet.CATypeNDESSCEPProxy:
		return fleet.ActivityEditedNDESSCEPProxy{}
	case fleet.CATypeDigiCert:
		return fleet.ActivityEditedDigiCert{Name: name}
	case fleet.CATypeCustomSCEPProxy:
		return fleet.ActivityEditedCustomSCEPProxy{Name: name}
	case fleet.CATypeHydrant:
		return fleet.ActivityEditedHydrant{Name: name}
	case fleet.CATypeCustomESTProxy:
		return fleet.ActivityEditedCustomESTProxy{Name: name}
	case fleet.CATypeSmallstep:
		return fleet.ActivityEditedSmallstep{Name: name}
	case fleet.CATypeEJBCA:
		return fleet.ActivityEditedEJBCA{Name: name}
	case fleet.CATypeGoogleCAS:
		return fleet.ActivityEditedGoogleCAS{Name: name}
	}
	return nil
}

func caDeletedActivity(caType, name string) activity_api.ActivityDetails {
	switch fleet.CAType(caType) {
	case fleet.CATypeNDESSCEPProxy:
		return fleet.ActivityDeletedNDESSCEPProxy{}
	case fleet.CATypeDigiCert:
		return fleet.ActivityDeletedDigiCert{Name: name}
	case fleet.CATypeCustomSCEPProxy:
		return fleet.ActivityDeletedCustomSCEPProxy{Name: name}
	case fleet.CATypeHydrant:
		return fleet.ActivityDeletedHydrant{Name: name}
	case fleet.CATypeCustomESTProxy:
		return fleet.ActivityDeletedCustomESTProxy{Name: name}
	case fleet.CATypeSmallstep:
		return fleet.ActivityDeletedSmallstep{Name: name}
	case fleet.CATypeEJBCA:
		return fleet.ActivityDeletedEJBCA{Name: name}
	case fleet.CATypeGoogleCAS:
		return fleet.ActivityDeletedGoogleCAS{Name: name}
	}
	return nil
}
