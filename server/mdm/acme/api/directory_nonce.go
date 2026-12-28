package api

import (
	"context"

	"github.com/Heretek-AI/noosphere/server/mdm/acme/internal/types"
)

type DirectoryNonceService interface {
	NewNonce(ctx context.Context, identifier string) error
	GetDirectory(ctx context.Context, identifier string) (*types.Directory, error)
	AuthenticateEnrollment(ctx context.Context, identifier string) error
}
