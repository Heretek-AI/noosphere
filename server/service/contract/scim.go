package contract

import "github.com/Heretek-AI/noosphere/server/fleet"

type ScimDetailsResponse struct {
	fleet.ScimDetails
	Err error `json:"-"`
}

func (r ScimDetailsResponse) Error() error {
	return r.Err
}
