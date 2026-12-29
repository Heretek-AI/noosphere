package service

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Heretek-AI/noosphere/server/contexts/ctxerr"
	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/Heretek-AI/noosphere/server/platform/endpointer"
	platform_http "github.com/Heretek-AI/noosphere/server/platform/http"
	commonCalendar "github.com/Heretek-AI/noosphere/server/service/calendar"
	"github.com/google/uuid"
)

type calendarWebhookRequest struct {
	eventUUID           string
	googleChannelID     string
	googleResourceState string
}

// DecodeRequest implement requestDecoder interface to take full control of decoding the request
func (calendarWebhookRequest) DecodeRequest(_ context.Context, r *http.Request) (interface{}, error) {
	var req calendarWebhookRequest
	eventUUID, ok := platform_http.PathVar(r, "event_uuid")
	if !ok {
		return nil, endpointer.ErrBadRoute
	}
	req.eventUUID = eventUUID

	req.googleChannelID = r.Header.Get("X-Goog-Channel-Id")
	req.googleResourceState = r.Header.Get("X-Goog-Resource-State")

	return &req, nil
}

type calendarWebhookResponse struct {
	Err error `json:"error,omitempty"`
}

func (r calendarWebhookResponse) Error() error { return r.Err }

func calendarWebhookEndpoint(ctx context.Context, request interface{}, svc fleet.Service) (fleet.Errorer, error) {
	req := request.(*calendarWebhookRequest)
	err := svc.CalendarWebhook(ctx, req.eventUUID, req.googleChannelID, req.googleResourceState)
	if err != nil {
		return calendarWebhookResponse{Err: err}, err
	}

	resp := calendarWebhookResponse{}
	return resp, nil
}

var errCalendarLockNotAcquired = errors.New("calendar event lock not acquired")

// CalendarWebhook handles Google Calendar push notifications for a host's
// maintenance-window event. It validates the notification channel, queues
// processing when another instance holds the event lock, and otherwise
// synchronizes the event from Google into Fleet.
func (svc *Service) CalendarWebhook(ctx context.Context, eventUUID string, channelID string, resourceState string) error {
	// skipauth: Google Calendar push callbacks are authenticated by the
	// unguessable event UUID + per-event notification channel ID.
	svc.authz.SkipAuthorization(ctx)

	details, err := svc.ds.GetCalendarEventDetailsByUUID(ctx, eventUUID)
	if err != nil {
		if fleet.IsNotFound(err) {
			// Stale callback for an event that was already rotated/deleted.
			return nil
		}
		return ctxerr.Wrap(ctx, err, "get calendar event details for webhook")
	}
	if resourceState == "sync" {
		return nil
	}
	var data calendarEventData
	if err := json.Unmarshal(details.Data, &data); err != nil {
		return ctxerr.Wrap(ctx, err, "decode calendar event data for webhook")
	}
	if data.ChannelID == "" || data.ChannelID != channelID {
		return fleet.NewPermissionError("invalid calendar channel id")
	}
	if svc.distributedLock == nil {
		return ctxerr.New(ctx, "calendar distributed lock is not configured")
	}

	recent, err := svc.distributedLock.Get(ctx, commonCalendar.RecentUpdateKeyPrefix+eventUUID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "check recent calendar update")
	}
	if recent != nil {
		return nil
	}

	reserved, err := svc.distributedLock.Get(ctx, commonCalendar.ReservedLockKeyPrefix+eventUUID)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "check reserved calendar lock")
	}
	if reserved != nil {
		if err := svc.distributedLock.AddToSet(ctx, commonCalendar.QueueKey, eventUUID); err != nil {
			return ctxerr.Wrap(ctx, err, "queue calendar event")
		}
		go svc.processCalendarWebhookWhenUnreserved(eventUUID)
		return nil
	}

	lockValue := uuid.NewString()
	acquired, err := svc.distributedLock.SetIfNotExist(ctx, commonCalendar.LockKeyPrefix+eventUUID, lockValue, commonCalendar.DistributedLockExpireMs)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "acquire calendar event lock")
	}
	if !acquired {
		return ctxerr.Wrap(ctx, svc.distributedLock.AddToSet(ctx, commonCalendar.QueueKey, eventUUID), "queue calendar event")
	}
	defer func() {
		_, _ = svc.distributedLock.ReleaseLock(context.Background(), commonCalendar.LockKeyPrefix+eventUUID, lockValue)
	}()

	if err := svc.processCalendarWebhookEvent(ctx, eventUUID, details); err != nil {
		return err
	}
	_ = svc.distributedLock.RemoveFromSet(ctx, commonCalendar.QueueKey, eventUUID)
	return nil
}

type calendarEventData struct {
	ID         string `json:"id"`
	ChannelID  string `json:"channel_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	ETag       string `json:"etag,omitempty"`
}

func (svc *Service) processCalendarWebhookWhenUnreserved(eventUUID string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	for {
		reserved, err := svc.distributedLock.Get(ctx, commonCalendar.ReservedLockKeyPrefix+eventUUID)
		if err != nil {
			return
		}
		if reserved == nil {
			break
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(50 * time.Millisecond):
		}
	}
	lockValue := uuid.NewString()
	acquired, err := svc.distributedLock.SetIfNotExist(ctx, commonCalendar.LockKeyPrefix+eventUUID, lockValue, commonCalendar.DistributedLockExpireMs)
	if err != nil || !acquired {
		return
	}
	defer func() {
		_, _ = svc.distributedLock.ReleaseLock(context.Background(), commonCalendar.LockKeyPrefix+eventUUID, lockValue)
	}()
	details, err := svc.ds.GetCalendarEventDetailsByUUID(ctx, eventUUID)
	if err != nil {
		return
	}
	if err := svc.processCalendarWebhookEvent(ctx, eventUUID, details); err == nil {
		_ = svc.distributedLock.RemoveFromSet(ctx, commonCalendar.QueueKey, eventUUID)
	}
}

func (svc *Service) processCalendarWebhookEvent(ctx context.Context, eventUUID string, details *fleet.CalendarEventDetails) error {
	appCfg, err := svc.ds.AppConfig(ctx)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get app config for calendar webhook")
	}
	if len(appCfg.Integrations.GoogleCalendar) == 0 {
		return ctxerr.New(ctx, "google calendar integration is not configured")
	}
	calConfig := &commonCalendar.Config{
		GoogleCalendarIntegration: *appCfg.Integrations.GoogleCalendar[0],
		ServerURL:                 appCfg.ServerSettings.ServerURL,
	}
	hostData, err := svc.calendarHostPolicyData(ctx, details)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get calendar host policy data")
	}
	userCalendar := commonCalendar.CreateUserCalendarFromConfig(ctx, calConfig, svc.logger)
	if err := userCalendar.Configure(details.Email); err != nil {
		return ctxerr.Wrap(ctx, err, "configure user calendar")
	}
	// The host is gone or now passing all calendar policies: stop watching the
	// event and leave the database row for the cron cleanup (which also deletes
	// the calendar event if still present).
	if details.HostID == nil || hostData.Passing {
		if err := userCalendar.StopEventChannel(&details.CalendarEvent); err != nil {
			return ctxerr.Wrap(ctx, err, "stop calendar event channel")
		}
		return nil
	}
	var generatedTag string
	var policyIDtoPolicy sync.Map
	genBodyFn := func(conflict bool) (string, bool, error) {
		var body string
		body, generatedTag = commonCalendar.GenerateCalendarEventBody(
			ctx, svc.ds, appCfg.OrgInfo.OrgName, hostData, &policyIDtoPolicy, conflict, svc.logger,
		)
		return body, true, nil
	}
	updatedEvent, _, err := userCalendar.GetAndUpdateEvent(
		&details.CalendarEvent, genBodyFn, fleet.CalendarGetAndUpdateEventOpts{UpdateTimezone: true},
	)
	if err != nil {
		return ctxerr.Wrap(ctx, err, "get or recreate calendar event")
	}
	if updatedEvent.UUID == "" {
		updatedEvent.UUID = details.UUID
	}
	if generatedTag != "" {
		if err := updatedEvent.SaveDataItems("body_tag", generatedTag); err != nil {
			return ctxerr.Wrap(ctx, err, "save calendar event body tag")
		}
	}
	if err := svc.ds.UpdateCalendarEvent(
		ctx, details.ID, updatedEvent.UUID, updatedEvent.StartTime, updatedEvent.EndTime, updatedEvent.Data, updatedEvent.TimeZone,
	); err != nil {
		return ctxerr.Wrap(ctx, err, "update calendar event from webhook")
	}
	// Mark the event as just updated so the echo callback from our own Google
	// API write is ignored. Very small durations are test overrides intended
	// to disable that suppression.
	if commonCalendar.RecentCalendarUpdateDuration > time.Millisecond {
		ttl := uint64(commonCalendar.RecentCalendarUpdateDuration / time.Millisecond)
		_, _ = svc.distributedLock.SetIfNotExist(
			ctx, commonCalendar.RecentUpdateKeyPrefix+eventUUID, commonCalendar.RecentCalendarUpdateValue, ttl,
		)
	}
	return nil
}

func (svc *Service) calendarHostPolicyData(ctx context.Context, details *fleet.CalendarEventDetails) (fleet.HostPolicyMembershipData, error) {
	hostData := fleet.HostPolicyMembershipData{Email: details.Email}
	if details.HostID != nil {
		hostData.HostID = *details.HostID
	}
	if details.TeamID == nil || details.HostID == nil {
		return hostData, nil
	}
	policies, err := svc.ds.GetCalendarPolicies(ctx, *details.TeamID)
	if err != nil {
		return hostData, err
	}
	policyIDs := make([]uint, 0, len(policies))
	for _, p := range policies {
		policyIDs = append(policyIDs, p.ID)
	}
	domain := ""
	if at := strings.LastIndex(details.Email, "@"); at >= 0 {
		domain = details.Email[at+1:]
	}
	hosts, err := svc.ds.GetTeamHostsPolicyMemberships(ctx, domain, *details.TeamID, policyIDs, details.HostID)
	if err == nil {
		for _, h := range hosts {
			if h.HostID == *details.HostID {
				h.Email = details.Email
				return h, nil
			}
		}
	}
	// Fall back to basic host details if policy membership could not be loaded.
	host, hostErr := svc.ds.Host(ctx, *details.HostID)
	if hostErr != nil {
		return hostData, nil
	}
	hostData.HostDisplayName = host.DisplayName()
	hostData.HostHardwareSerial = host.HardwareSerial
	return hostData, nil
}
