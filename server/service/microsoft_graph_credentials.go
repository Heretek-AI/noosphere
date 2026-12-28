package service

import (
	"context"
	"fmt"
	"strings"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/microsoft/msgraph"
)

/////////////////////////////////////////////////////////////////////////////////
// GET /microsoft_graph_credentials
/////////////////////////////////////////////////////////////////////////////////

type listMicrosoftGraphCredentialsResponse struct {
	MicrosoftGraphCredentials []*fleet.MicrosoftGraphCredentialMetadata `json:"microsoft_graph_credentials"`
	Err                       error                                     `json:"error,omitempty"`
}

func (r listMicrosoftGraphCredentialsResponse) Error() error { return r.Err }

func listMicrosoftGraphCredentialsEndpoint(ctx context.Context, _ any, svc fleet.Service) (fleet.Errorer, error) {
	creds, err := svc.ListMicrosoftGraphCredentials(ctx)
	if err != nil {
		return listMicrosoftGraphCredentialsResponse{Err: err}, nil
	}
	return listMicrosoftGraphCredentialsResponse{MicrosoftGraphCredentials: creds}, nil
}

func (svc *Service) ListMicrosoftGraphCredentials(ctx context.Context) ([]*fleet.MicrosoftGraphCredentialMetadata, error) {
	if err := svc.authz.Authorize(ctx, &fleet.MicrosoftGraphCredential{}, fleet.ActionRead); err != nil {
		return nil, err
	}
	return svc.ds.ListMicrosoftGraphCredentialMetadata(ctx)
}

/////////////////////////////////////////////////////////////////////////////////
// PUT /microsoft_graph_credentials
/////////////////////////////////////////////////////////////////////////////////

type applyMicrosoftGraphCredentialsRequest struct {
	MicrosoftGraphCredentials []fleet.MicrosoftGraphCredential `json:"microsoft_graph_credentials"`
	DryRun                    bool                             `json:"dry_run"`
}

type applyMicrosoftGraphCredentialsResponse struct {
	Err error `json:"error,omitempty"`
}

func (r applyMicrosoftGraphCredentialsResponse) Error() error { return r.Err }

func applyMicrosoftGraphCredentialsEndpoint(ctx context.Context, request any, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*applyMicrosoftGraphCredentialsRequest)
	if err := svc.ApplyMicrosoftGraphCredentials(ctx, req.MicrosoftGraphCredentials, req.DryRun); err != nil {
		return applyMicrosoftGraphCredentialsResponse{Err: err}, nil
	}
	return applyMicrosoftGraphCredentialsResponse{}, nil
}

func equalGraphID(a, b string) bool {
	return strings.EqualFold(a, b)
}

func (svc *Service) ApplyMicrosoftGraphCredentials(ctx context.Context, creds []fleet.MicrosoftGraphCredential, dryRun bool) error {
	if err := svc.authz.Authorize(ctx, &fleet.MicrosoftGraphCredential{}, fleet.ActionWrite); err != nil {
		return err
	}
	if len(creds) > 1 {
		return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(
			"microsoft_graph_credentials",
			"Only 1 Microsoft Graph credential can be configured",
		))
	}

	for i := range creds {
		if !fleet.IsValidEntraGUID(creds[i].TenantID) {
			return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(
				"microsoft_graph_credentials",
				fmt.Sprintf("Invalid Entra tenant ID %q", creds[i].TenantID),
			))
		}
		if !fleet.IsValidEntraGUID(creds[i].ClientID) {
			return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(
				"microsoft_graph_credentials",
				fmt.Sprintf("Invalid Entra client ID %q", creds[i].ClientID),
			))
		}
	}

	existingMeta, err := svc.ds.ListMicrosoftGraphCredentialMetadata(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "list stored Microsoft Graph credential metadata")
	}
	if len(creds) > 0 {
		existingCreds, err := svc.ds.ListMicrosoftGraphCredentials(ctx)
		if err != nil {
			return ctxerr.Wrap(ctx, err, "list stored Microsoft Graph credentials")
		}

		// Resolve masked secrets against the matching stored credential.
		for i := range creds {
			if creds[i].ClientSecret != fleet.MaskedPassword {
				if creds[i].ClientSecret == "" {
					return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(
						"microsoft_graph_credentials",
						"client_secret must be provided",
					))
				}
				continue
			}
			var match *fleet.MicrosoftGraphCredential
			for _, stored := range existingCreds {
				if equalGraphID(stored.TenantID, creds[i].TenantID) && equalGraphID(stored.ClientID, creds[i].ClientID) {
					match = stored
					break
				}
			}
			if match == nil || match.ClientSecret == "" {
				return ctxerr.Wrap(ctx, fleet.NewInvalidArgumentError(
					"microsoft_graph_credentials",
					"client_secret must be provided when changing the tenant or client ID",
				))
			}
			creds[i].ClientSecret = match.ClientSecret
		}

		var upsert []*fleet.MicrosoftGraphCredential
		for i := range creds {
			cred := creds[i]
			var stored *fleet.MicrosoftGraphCredential
			for _, candidate := range existingCreds {
				if equalGraphID(candidate.TenantID, cred.TenantID) {
					stored = candidate
					break
				}
			}
			if stored != nil && stored.Equal(cred) {
				continue
			}

			factory := svc.msGraphClientFactory
			if factory == nil {
				factory = msgraph.NewClient
			}
			client, err := factory(&cred)
			if err != nil {
				return ctxerr.Wrap(ctx, err, "build Microsoft Graph client")
			}
			if err := client.VerifyCredential(ctx); err != nil {
				msg := msgraph.UserFacingMessage(err)
				if msg == "" {
					msg = err.Error()
				}
				return ctxerr.New(ctx, msg)
			}
			cred.CredentialInvalid = false
			upsert = append(upsert, &cred)
		}

		var deleteTenantIDs []string
		for _, stored := range existingMeta {
			keep := false
			for i := range creds {
				if equalGraphID(creds[i].TenantID, stored.TenantID) {
					keep = true
					break
				}
			}
			if !keep {
				deleteTenantIDs = append(deleteTenantIDs, stored.TenantID)
			}
		}

		if dryRun {
			return nil
		}
		if len(upsert) == 0 && len(deleteTenantIDs) == 0 {
			return nil
		}
		if err := svc.ds.ReplaceMicrosoftGraphCredentials(ctx, upsert, deleteTenantIDs); err != nil {
			return ctxerr.Wrap(ctx, err, "replace Microsoft Graph credentials")
		}
		if err := svc.ds.UpdateMicrosoftGraphCredentialInvalidAggregate(ctx); err != nil {
			return ctxerr.Wrap(ctx, err, "update Microsoft Graph credential aggregate status")
		}
		return nil
	}

	// No incoming credentials: delete everything, using only the metadata query
	// so deletion never depends on decrypting stored secrets.
	var deleteTenantIDs []string
	for _, stored := range existingMeta {
		deleteTenantIDs = append(deleteTenantIDs, stored.TenantID)
	}
	if dryRun || len(deleteTenantIDs) == 0 {
		return nil
	}
	if err := svc.ds.ReplaceMicrosoftGraphCredentials(ctx, nil, deleteTenantIDs); err != nil {
		return ctxerr.Wrap(ctx, err, "delete Microsoft Graph credentials")
	}
	if err := svc.ds.UpdateMicrosoftGraphCredentialInvalidAggregate(ctx); err != nil {
		return ctxerr.Wrap(ctx, err, "update Microsoft Graph credential aggregate status")
	}
	return nil
}
