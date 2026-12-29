// Package calendar provides the calendar integration used by Fleet's
// maintenance window automations.
package calendar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/google/uuid"
	"golang.org/x/oauth2/google"
	googleCalendar "google.golang.org/api/calendar/v3"
	"google.golang.org/api/googleapi"
	"google.golang.org/api/option"
)

// GoogleCalendarConfig holds the configuration required to connect to Google
// Calendar.
type GoogleCalendarConfig struct {
	Context           context.Context
	IntegrationConfig *fleet.GoogleCalendarIntegration
	ServerURL         string
	Logger            *slog.Logger
	// APIEndpoint overrides the Google Calendar API endpoint (tests only).
	APIEndpoint string
	// HTTPClient overrides the OAuth HTTP client (tests only).
	HTTPClient *http.Client
}

// GoogleCalendar implements fleet.UserCalendar against Google Calendar, with
// an in-memory mock selected by the calendar.MockEmail service account.
type GoogleCalendar struct {
	config     *GoogleCalendarConfig
	userEmail  string
	mock       bool
	service    *googleCalendar.Service
	configured bool
}

var _ fleet.UserCalendar = (*GoogleCalendar)(nil)

const (
	calendarEventDuration = 30 * time.Minute
	businessDayStartHour  = 9
	businessDayEndHour    = 17
)

type calendarEventData struct {
	ID         string `json:"id"`
	ChannelID  string `json:"channel_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	ETag       string `json:"etag,omitempty"`
}

// NewGoogleCalendar creates a new GoogleCalendar for the given configuration.
func NewGoogleCalendar(cfg *GoogleCalendarConfig) fleet.UserCalendar {
	return &GoogleCalendar{config: cfg}
}

func (g *GoogleCalendar) isMock() bool {
	if g.config == nil || g.config.IntegrationConfig == nil {
		return false
	}
	return g.config.IntegrationConfig.ApiKey.Values[fleet.GoogleCalendarEmail] == MockEmail
}

func (g *GoogleCalendar) Configure(userEmail string) error {
	g.userEmail = userEmail
	if g.config == nil || g.config.IntegrationConfig == nil {
		return errors.New("google calendar integration is not configured")
	}
	if g.isMock() {
		g.mock = true
		g.configured = true
		return nil
	}
	keyJSON, err := json.Marshal(g.config.IntegrationConfig.ApiKey.Values)
	if err != nil {
		return fmt.Errorf("marshal google calendar service account: %w", err)
	}
	ctx := g.config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	jwtConfig, err := google.JWTConfigFromJSON(keyJSON, googleCalendar.CalendarScope)
	if err != nil {
		return fmt.Errorf("parse google calendar service account: %w", err)
	}
	jwtConfig.Subject = userEmail
	opts := []option.ClientOption{option.WithTokenSource(jwtConfig.TokenSource(ctx))}
	if g.config.HTTPClient != nil {
		opts = append(opts, option.WithHTTPClient(g.config.HTTPClient))
	}
	if g.config.APIEndpoint != "" {
		opts = append(opts, option.WithEndpoint(g.config.APIEndpoint))
	}
	service, err := googleCalendar.NewService(ctx, opts...)
	if err != nil {
		return fmt.Errorf("create google calendar service: %w", err)
	}
	g.service = service
	g.configured = true
	g.mock = false
	return nil
}

func (g *GoogleCalendar) ensureConfigured() error {
	if !g.configured {
		return g.Configure(g.userEmail)
	}
	return nil
}

func calendarEventFromGoogle(ev *googleCalendar.Event, existingData []byte) (*fleet.CalendarEvent, error) {
	if ev == nil {
		return nil, errors.New("nil google calendar event")
	}
	startTime, endTime, tz, err := googleEventTimes(ev)
	if err != nil {
		return nil, err
	}
	dataMap := map[string]any{}
	if len(existingData) > 0 {
		_ = json.Unmarshal(existingData, &dataMap)
	}
	if dataMap == nil {
		dataMap = map[string]any{}
	}
	dataMap["id"] = ev.Id
	if ev.Etag != "" {
		dataMap["etag"] = ev.Etag
	}
	data, err := json.Marshal(dataMap)
	if err != nil {
		return nil, err
	}
	return &fleet.CalendarEvent{
		StartTime: startTime,
		EndTime:   endTime,
		TimeZone:  &tz,
		Data:      data,
	}, nil
}

func googleEventTimes(ev *googleCalendar.Event) (time.Time, time.Time, string, error) {
	if ev.Start == nil || ev.End == nil {
		return time.Time{}, time.Time{}, "", errors.New("calendar event missing start or end")
	}
	startTime, err := time.Parse(time.RFC3339, ev.Start.DateTime)
	if err != nil {
		return time.Time{}, time.Time{}, "", fmt.Errorf("parse calendar start: %w", err)
	}
	endTime, err := time.Parse(time.RFC3339, ev.End.DateTime)
	if err != nil {
		return time.Time{}, time.Time{}, "", fmt.Errorf("parse calendar end: %w", err)
	}
	tz := ev.Start.TimeZone
	if tz == "" {
		tz = "UTC"
	}
	return startTime, endTime, tz, nil
}

func businessSlot(dateOfEvent time.Time, busy []time.Time) (time.Time, time.Time, bool) {
	// A midnight timestamp (from the cron) means "schedule on this day". A
	// non-midnight timestamp is the earliest acceptable start (used when
	// recreating a deleted event after its previous start).
	start := dateOfEvent
	midnight := start.Hour() == 0 && start.Minute() == 0 && start.Second() == 0 && start.Nanosecond() == 0
	if midnight {
		start = time.Date(start.Year(), start.Month(), start.Day(), businessDayStartHour, 0, 0, 0, start.Location())
	} else {
		start = time.Date(start.Year(), start.Month(), start.Day(), start.Hour(), start.Minute(), 0, 0, start.Location())
		if start.Before(time.Date(start.Year(), start.Month(), start.Day(), businessDayStartHour, 0, 0, 0, start.Location())) {
			start = time.Date(start.Year(), start.Month(), start.Day(), businessDayStartHour, 0, 0, 0, start.Location())
		}
		if rem := start.Minute() % 30; rem != 0 {
			start = start.Add(time.Duration(30-rem) * time.Minute)
		}
	}
	endOfDay := time.Date(start.Year(), start.Month(), start.Day(), businessDayEndHour, 0, 0, 0, start.Location())
	for slot := start; !slot.After(endOfDay); slot = slot.Add(calendarEventDuration) {
		slotEnd := slot.Add(calendarEventDuration)
		if slotEnd.After(endOfDay) {
			break
		}
		conflict := false
		for _, busyStart := range busy {
			if sameDay(slot, busyStart) && slot.Before(busyStart.Add(calendarEventDuration)) && slotEnd.After(busyStart) {
				conflict = true
				break
			}
		}
		if !conflict {
			return slot, slotEnd, true
		}
	}
	return time.Time{}, time.Time{}, false
}

func sameDay(a, b time.Time) bool {
	ay, am, ad := a.Date()
	by, bm, bd := b.Date()
	return ay == by && am == bm && ad == bd
}

func (g *GoogleCalendar) CreateEvent(dateOfEvent time.Time, genBodyFn fleet.CalendarGenBodyFn, opts fleet.CalendarCreateEventOpts) (*fleet.CalendarEvent, error) {
	if err := g.ensureConfigured(); err != nil {
		return nil, err
	}
	body, _, err := genBodyFn(false)
	if err != nil {
		return nil, err
	}
	if g.mock {
		return g.createMockEvent(dateOfEvent, opts.EventUUID, g.userEmail, body)
	}
	ctx := g.config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	busy, err := g.googleBusyTimes(ctx, dateOfEvent)
	if err != nil {
		return nil, err
	}
	start, end, ok := businessSlot(dateOfEvent, busy)
	if !ok {
		return nil, fleet.DayEndedError{Msg: "no availability left on this day"}
	}
	tz := "UTC"
	if loc := dateOfEvent.Location(); loc != nil {
		if name, err := tzName(loc); err == nil && name != "" {
			tz = name
		}
	}
	eventUUID := opts.EventUUID
	if eventUUID == "" {
		eventUUID = uuid.NewString()
	}
	gevent := &googleCalendar.Event{
		Summary:     "Scheduled maintenance",
		Description: body,
		Start:       &googleCalendar.EventDateTime{DateTime: start.Format(time.RFC3339), TimeZone: tz},
		End:         &googleCalendar.EventDateTime{DateTime: end.Format(time.RFC3339), TimeZone: tz},
	}
	created, err := g.service.Events.Insert("primary", gevent).Do()
	if err != nil {
		return nil, err
	}
	channelID := uuid.NewString()
	resourceID := ""
	if g.config.ServerURL != "" {
		channel, err := g.service.Events.Watch("primary", &googleCalendar.Channel{
			Id:      channelID,
			Type:    "web_hook",
			Address: strings.TrimRight(g.config.ServerURL, "/") + "/api/v1/fleet/calendar/webhook/" + eventUUID,
		}).Do()
		if err != nil {
			return nil, err
		}
		channelID = channel.Id
		resourceID = channel.ResourceId
	}
	data, err := json.Marshal(calendarEventData{ID: created.Id, ChannelID: channelID, ResourceID: resourceID, ETag: created.Etag})
	if err != nil {
		return nil, err
	}
	return &fleet.CalendarEvent{
		UUID:      eventUUID,
		Email:     g.userEmail,
		StartTime: start,
		EndTime:   end,
		TimeZone:  &tz,
		Data:      data,
	}, nil
}

func tzName(loc *time.Location) (string, error) {
	if loc == nil || loc == time.UTC {
		return "UTC", nil
	}
	name, _ := time.Now().In(loc).Zone()
	if loc.String() == "Local" || name == "" {
		return loc.String(), nil
	}
	return loc.String(), nil
}

func (g *GoogleCalendar) googleBusyTimes(ctx context.Context, dateOfEvent time.Time) ([]time.Time, error) {
	dayStart := time.Date(dateOfEvent.Year(), dateOfEvent.Month(), dateOfEvent.Day(), 0, 0, 0, 0, dateOfEvent.Location())
	events, err := g.service.Events.List("primary").
		TimeMin(dayStart.Format(time.RFC3339)).
		TimeMax(dayStart.Add(24 * time.Hour).Format(time.RFC3339)).
		SingleEvents(true).
		OrderBy("startTime").
		Do()
	if err != nil {
		return nil, err
	}
	var busy []time.Time
	for _, item := range events.Items {
		if item.Start == nil || item.Start.DateTime == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, item.Start.DateTime); err == nil {
			busy = append(busy, t)
		}
	}
	return busy, nil
}

func (g *GoogleCalendar) GetAndUpdateEvent(event *fleet.CalendarEvent, genBodyFn fleet.CalendarGenBodyFn, opts fleet.CalendarGetAndUpdateEventOpts) (*fleet.CalendarEvent, bool, error) {
	if err := g.ensureConfigured(); err != nil {
		return nil, false, err
	}
	var data calendarEventData
	if err := json.Unmarshal(event.Data, &data); err != nil {
		return nil, false, fmt.Errorf("decode calendar event data: %w", err)
	}
	if g.mock {
		return g.getAndUpdateMockEvent(event, data, genBodyFn)
	}
	ctx := g.config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	gev, err := g.service.Events.Get("primary", data.ID).Do()
	if err != nil {
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) && (apiErr.Code == 404 || apiErr.Code == 410) {
			// The user deleted the event: stop the old channel and schedule a
			// replacement, preserving the Fleet event UUID.
			_ = g.StopEventChannel(event)
			replacement, err := g.recreateCalendarEvent(event, genBodyFn)
			if err != nil {
				return nil, false, err
			}
			replacement.UUID = event.UUID
			replacement.Email = event.Email
			return replacement, true, nil
		}
		return nil, false, err
	}
	updated, err := calendarEventFromGoogle(gev, event.Data)
	if err != nil {
		return nil, false, err
	}
	updated.UUID = event.UUID
	updated.Email = event.Email
	if opts.UpdateTimezone && updated.TimeZone != nil {
		// Timezone is already read from the calendar event start.
	}
	return updated, updated.StartTime != event.StartTime || updated.EndTime != event.EndTime ||
		!jsonBytesEqual(updated.Data, event.Data), nil
}

func jsonBytesEqual(a, b []byte) bool {
	var av, bv any
	if json.Unmarshal(a, &av) != nil || json.Unmarshal(b, &bv) != nil {
		return string(a) == string(b)
	}
	aj, _ := json.Marshal(av)
	bj, _ := json.Marshal(bv)
	return string(aj) == string(bj)
}

func (g *GoogleCalendar) recreateCalendarEvent(event *fleet.CalendarEvent, genBodyFn fleet.CalendarGenBodyFn) (*fleet.CalendarEvent, error) {
	earliest := event.StartTime.Add(calendarEventDuration)
	if event.StartTime.IsZero() {
		earliest = time.Now()
	}
	body, _, err := genBodyFn(false)
	if err != nil {
		return nil, err
	}
	if g.mock {
		return g.createMockEvent(earliest, event.UUID, g.userEmail, body)
	}
	ctx := g.config.Context
	if ctx == nil {
		ctx = context.Background()
	}
	busy, err := g.googleBusyTimes(ctx, earliest)
	if err != nil {
		return nil, err
	}
	start, end, ok := businessSlot(earliest, busy)
	if !ok {
		start, end, ok = businessSlot(earliest.AddDate(0, 0, 1), busy)
		if !ok {
			return nil, fleet.DayEndedError{Msg: "no availability left on this day"}
		}
	}
	tz := "UTC"
	if loc := earliest.Location(); loc != nil {
		if name, err := tzName(loc); err == nil && name != "" {
			tz = name
		}
	}
	created, err := g.service.Events.Insert("primary", &googleCalendar.Event{
		Summary:     "Scheduled maintenance",
		Description: body,
		Start:       &googleCalendar.EventDateTime{DateTime: start.Format(time.RFC3339), TimeZone: tz},
		End:         &googleCalendar.EventDateTime{DateTime: end.Format(time.RFC3339), TimeZone: tz},
	}).Do()
	if err != nil {
		return nil, err
	}
	channelID := uuid.NewString()
	resourceID := ""
	if g.config.ServerURL != "" {
		channel, err := g.service.Events.Watch("primary", &googleCalendar.Channel{
			Id:      channelID,
			Type:    "web_hook",
			Address: strings.TrimRight(g.config.ServerURL, "/") + "/api/v1/fleet/calendar/webhook/" + event.UUID,
		}).Do()
		if err != nil {
			return nil, err
		}
		channelID = channel.Id
		resourceID = channel.ResourceId
	}
	data, err := json.Marshal(calendarEventData{ID: created.Id, ChannelID: channelID, ResourceID: resourceID, ETag: created.Etag})
	if err != nil {
		return nil, err
	}
	return &fleet.CalendarEvent{
		UUID:      event.UUID,
		Email:     event.Email,
		StartTime: start,
		EndTime:   end,
		TimeZone:  &tz,
		Data:      data,
	}, nil
}

func (g *GoogleCalendar) UpdateEventBody(event *fleet.CalendarEvent, genBodyFn fleet.CalendarGenBodyFn) (string, error) {
	if err := g.ensureConfigured(); err != nil {
		return "", err
	}
	var data calendarEventData
	if err := json.Unmarshal(event.Data, &data); err != nil {
		return "", fmt.Errorf("decode calendar event data: %w", err)
	}
	body, _, err := genBodyFn(false)
	if err != nil {
		return "", err
	}
	if g.mock {
		return g.updateMockEventBody(data.ID, body)
	}
	gev, err := g.service.Events.Get("primary", data.ID).Do()
	if err != nil {
		return "", err
	}
	gev.Description = body
	updated, err := g.service.Events.Update("primary", data.ID, gev).Do()
	if err != nil {
		return "", err
	}
	return updated.Etag, nil
}

func (g *GoogleCalendar) DeleteEvent(event *fleet.CalendarEvent) error {
	if err := g.ensureConfigured(); err != nil {
		return err
	}
	var data calendarEventData
	if err := json.Unmarshal(event.Data, &data); err != nil {
		return fmt.Errorf("decode calendar event data: %w", err)
	}
	if g.mock {
		mockMu.Lock()
		delete(mockEvents, data.ID)
		mockMu.Unlock()
		return nil
	}
	if err := g.service.Events.Delete("primary", data.ID).Do(); err != nil {
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) && (apiErr.Code == 404 || apiErr.Code == 410) {
			return nil
		}
		return err
	}
	return nil
}

func (g *GoogleCalendar) StopEventChannel(event *fleet.CalendarEvent) error {
	if err := g.ensureConfigured(); err != nil {
		return err
	}
	var data calendarEventData
	if err := json.Unmarshal(event.Data, &data); err != nil {
		return fmt.Errorf("decode calendar event data: %w", err)
	}
	if data.ChannelID == "" {
		return nil
	}
	if g.mock {
		stopMockChannel(data.ChannelID)
		return nil
	}
	if err := g.service.Channels.Stop(&googleCalendar.Channel{Id: data.ChannelID, ResourceId: data.ResourceID}).Do(); err != nil {
		var apiErr *googleapi.Error
		if errors.As(err, &apiErr) && (apiErr.Code == 404 || apiErr.Code == 410) {
			return nil
		}
		return err
	}
	return nil
}

func (g *GoogleCalendar) Get(event *fleet.CalendarEvent, key string) (interface{}, error) {
	var data map[string]interface{}
	if err := json.Unmarshal(event.Data, &data); err != nil {
		return nil, err
	}
	return data[key], nil
}

// RemoteError reports whether err is a failure returned by the remote
// calendar provider (rather than an internal Fleet error), along with the HTTP
// status code (0 if none) and the response body or message to surface.
func RemoteError(err error) (isRemote bool, statusCode int, body string) {
	if err == nil {
		return false, 0, ""
	}
	var apiErr *googleapi.Error
	if errors.As(err, &apiErr) {
		return true, apiErr.Code, apiErr.Body
	}
	// OAuth token endpoint failures surface as remote authentication errors.
	msg := err.Error()
	if strings.Contains(msg, "invalid_grant") || strings.Contains(msg, "oauth2:") {
		return true, 0, msg
	}
	return false, 0, ""
}

// MockEmail is the email address used by the Google Calendar mock helpers.
const MockEmail = "calendar-mock@example.com"

var (
	mockMu            sync.Mutex
	mockEvents        = map[string]*googleCalendar.Event{}
	mockChannels      = map[string]struct{}{}
	mockEventSeq      int
	mockChannelSeq    int
	mockChannelsCount int
)

// ClearMockEvents removes all mock calendar events.
func ClearMockEvents() {
	mockMu.Lock()
	defer mockMu.Unlock()
	mockEvents = map[string]*googleCalendar.Event{}
	mockEventSeq = 0
}

// ClearMockChannels removes all mock calendar notification channels.
func ClearMockChannels() {
	mockMu.Lock()
	defer mockMu.Unlock()
	mockChannels = map[string]struct{}{}
	mockChannelSeq = 0
	mockChannelsCount = 0
}

// ListGoogleMockEvents returns the current mock calendar events keyed by event ID.
func ListGoogleMockEvents() map[string]*googleCalendar.Event {
	mockMu.Lock()
	defer mockMu.Unlock()
	out := make(map[string]*googleCalendar.Event, len(mockEvents))
	for id, event := range mockEvents {
		out[id] = event
	}
	return out
}

// MockChannelsCount returns the number of active mock calendar channels.
func MockChannelsCount() int {
	mockMu.Lock()
	defer mockMu.Unlock()
	return mockChannelsCount
}

// SetMockEventsToNow moves all mock calendar events to the current time while
// preserving each event's duration.
func SetMockEventsToNow() {
	mockMu.Lock()
	defer mockMu.Unlock()
	now := time.Now()
	for _, event := range mockEvents {
		if event == nil {
			continue
		}
		duration := calendarEventDuration
		if event.Start != nil && event.End != nil {
			if start, err1 := time.Parse(time.RFC3339, event.Start.DateTime); err1 == nil {
				if end, err2 := time.Parse(time.RFC3339, event.End.DateTime); err2 == nil && end.After(start) {
					duration = end.Sub(start)
				}
			}
		}
		if event.Start != nil {
			event.Start.DateTime = now.Format(time.RFC3339)
		}
		if event.End != nil {
			event.End.DateTime = now.Add(duration).Format(time.RFC3339)
		}
	}
}

func (g *GoogleCalendar) createMockEvent(dateOfEvent time.Time, eventUUID, email, body string) (*fleet.CalendarEvent, error) {
	return g.createMockEventWithChannel(dateOfEvent, eventUUID, email, body, "", "")
}

func (g *GoogleCalendar) createMockEventWithChannel(dateOfEvent time.Time, eventUUID, email, body, reuseChannelID, reuseResourceID string) (*fleet.CalendarEvent, error) {
	mockMu.Lock()
	defer mockMu.Unlock()
	var busy []time.Time
	for _, ev := range mockEvents {
		if ev == nil || ev.Start == nil {
			continue
		}
		if t, err := time.Parse(time.RFC3339, ev.Start.DateTime); err == nil {
			busy = append(busy, t)
		}
	}
	start, end, ok := businessSlot(dateOfEvent, busy)
	if !ok {
		return nil, fleet.DayEndedError{Msg: "no availability left on this day"}
	}
	mockEventSeq++
	id := strconv.Itoa(mockEventSeq)
	channelID := reuseChannelID
	resourceID := reuseResourceID
	if channelID == "" || !containsMockChannelLocked(channelID) {
		mockChannelSeq++
		channelID = fmt.Sprintf("channel-%d", mockChannelSeq)
		resourceID = fmt.Sprintf("resource-%d", mockChannelSeq)
		mockChannels[channelID] = struct{}{}
	}
	mockChannelsCount = len(mockChannels)
	tz := "UTC"
	ev := &googleCalendar.Event{
		Id:          id,
		Summary:     "Scheduled maintenance",
		Description: body,
		Etag:        fmt.Sprintf("etag-%s", uuid.NewString()),
		Start:       &googleCalendar.EventDateTime{DateTime: start.Format(time.RFC3339), TimeZone: tz},
		End:         &googleCalendar.EventDateTime{DateTime: end.Format(time.RFC3339), TimeZone: tz},
	}
	mockEvents[id] = ev
	if eventUUID == "" {
		eventUUID = uuid.NewString()
	}
	if email == "" {
		email = g.userEmail
	}
	data, err := json.Marshal(calendarEventData{ID: id, ChannelID: channelID, ResourceID: resourceID, ETag: ev.Etag})
	if err != nil {
		return nil, err
	}
	return &fleet.CalendarEvent{
		UUID:      eventUUID,
		Email:     email,
		StartTime: start,
		EndTime:   end,
		TimeZone:  &tz,
		Data:      data,
	}, nil
}

func (g *GoogleCalendar) getAndUpdateMockEvent(event *fleet.CalendarEvent, data calendarEventData, genBodyFn fleet.CalendarGenBodyFn) (*fleet.CalendarEvent, bool, error) {
	mockMu.Lock()
	ev, ok := mockEvents[data.ID]
	if ok && ev != nil && ev.Start != nil && ev.End != nil {
		start, err1 := time.Parse(time.RFC3339, ev.Start.DateTime)
		end, err2 := time.Parse(time.RFC3339, ev.End.DateTime)
		if err1 == nil && err2 == nil {
			dataMap := map[string]any{}
			_ = json.Unmarshal(event.Data, &dataMap)
			if dataMap == nil {
				dataMap = map[string]any{}
			}
			dataMap["id"] = ev.Id
			dataMap["etag"] = ev.Etag
			if data.ChannelID != "" {
				dataMap["channel_id"] = data.ChannelID
			}
			if data.ResourceID != "" {
				dataMap["resource_id"] = data.ResourceID
			}
			newData, _ := json.Marshal(dataMap)
			tz := ev.Start.TimeZone
			if tz == "" {
				tz = "UTC"
			}
			mockMu.Unlock()
			updated := &fleet.CalendarEvent{
				ID:        event.ID,
				UUID:      event.UUID,
				Email:     event.Email,
				StartTime: start,
				EndTime:   end,
				TimeZone:  &tz,
				Data:      newData,
			}
			return updated, start != event.StartTime || end != event.EndTime || string(newData) != string(event.Data), nil
		}
	}
	mockMu.Unlock()

	// The event disappeared from the user calendar: schedule a replacement after
	// the previous start time, keeping the existing notification channel (it
	// watches the user's calendar, not the individual event).
	body, _, err := genBodyFn(false)
	if err != nil {
		return nil, false, err
	}
	earliest := event.StartTime.Add(calendarEventDuration)
	if event.StartTime.IsZero() {
		earliest = time.Now()
	}
	created, err := g.createMockEventWithChannel(earliest, event.UUID, event.Email, body, data.ChannelID, data.ResourceID)
	if err != nil {
		return nil, false, err
	}
	return created, true, nil
}

func containsMockChannelLocked(id string) bool {
	_, ok := mockChannels[id]
	return ok
}

func (g *GoogleCalendar) updateMockEventBody(id, body string) (string, error) {
	mockMu.Lock()
	defer mockMu.Unlock()
	ev, ok := mockEvents[id]
	if !ok || ev == nil {
		return "", errors.New("calendar event not found")
	}
	ev.Description = body
	ev.Etag = fmt.Sprintf("etag-%s", uuid.NewString())
	return ev.Etag, nil
}

func stopMockChannel(channelID string) {
	mockMu.Lock()
	defer mockMu.Unlock()
	if _, ok := mockChannels[channelID]; !ok {
		return
	}
	delete(mockChannels, channelID)
	mockChannelsCount = len(mockChannels)
}
