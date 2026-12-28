package api

import (
	"context"

	"github.com/Heretek-AI/noosphere/server/mdm/acme/internal/types"
)

type ChallengeService interface {
	ValidateChallenge(ctx context.Context, enrollment *types.Enrollment, account *types.Account, challengeID uint, payload string) (*types.ChallengeResponse, error)
}
