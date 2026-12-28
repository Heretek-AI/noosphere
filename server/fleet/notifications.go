package fleet

import (
	"github.com/Heretek-AI/noosphere/server/notifications/api"
)

const FleetDesktopExitCodeAnotherToastDisplayed = 50

// NotificationsWriteService is the subset of the notifications bounded
// context service used by the rest of the Service implementation.
type NotificationsWriteService interface {
	api.RecordOutcomeService
	api.NotificationLookupService
	api.CreateNotificationService
	api.SetNotificationStatusService
	api.SetNotificationPayloadService
	api.FailNotificationsForHostService
}
