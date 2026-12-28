// Package calendar provides the calendar integration used by Fleet's
// maintenance window automations.
//
// This build ships a clean-room stub implementation: Google Calendar
// synchronization is not implemented here, but the exported surface remains
// compatible with callers in server/service/calendar.
package calendar

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	googleCalendar "google.golang.org/api/calendar/v3"
	"google.golang.org/api/googleapi"
)

// GoogleCalendarConfig holds the configuration required to connect to Google
// Calendar.
type GoogleCalendarConfig struct {
	Context           context.Context
	IntegrationConfig *fleet.GoogleCalendarIntegration
	ServerURL         string
	Logger            *slog.Logger
}

var errNotImplemented = errors.New("google calendar integration is not implemented in this build")

// GoogleCalendar is a stub implementation of fleet.UserCalendar.
type GoogleCalendar struct {
	config    *GoogleCalendarConfig
	userEmail string
}

var _ fleet.UserCalendar = (*GoogleCalendar)(nil)

// NewGoogleCalendar creates a new GoogleCalendar for the given configuration.
func NewGoogleCalendar(cfg *GoogleCalendarConfig) fleet.UserCalendar {
	return &GoogleCalendar{config: cfg}
}

func (g *GoogleCalendar) Configure(userEmail string) error {
	g.userEmail = userEmail
	return nil
}

func (g *GoogleCalendar) CreateEvent(
	dateOfEvent time.Time,
	genBodyFn fleet.CalendarGenBodyFn,
	opts fleet.CalendarCreateEventOpts,
) (*fleet.CalendarEvent, error) {
	return nil, errNotImplemented
}

func (g *GoogleCalendar) GetAndUpdateEvent(
	event *fleet.CalendarEvent,
	genBodyFn fleet.CalendarGenBodyFn,
	opts fleet.CalendarGetAndUpdateEventOpts,
) (*fleet.CalendarEvent, bool, error) {
	return nil, false, errNotImplemented
}

func (g *GoogleCalendar) UpdateEventBody(event *fleet.CalendarEvent, genBodyFn fleet.CalendarGenBodyFn) (string, error) {
	return "", errNotImplemented
}

func (g *GoogleCalendar) DeleteEvent(event *fleet.CalendarEvent) error {
	return errNotImplemented
}

func (g *GoogleCalendar) StopEventChannel(event *fleet.CalendarEvent) error {
	return errNotImplemented
}

func (g *GoogleCalendar) Get(event *fleet.CalendarEvent, key string) (interface{}, error) {
	return nil, errNotImplemented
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
	mockChannelsCount int
)

// ClearMockEvents removes all mock calendar events.
func ClearMockEvents() {
	mockMu.Lock()
	defer mockMu.Unlock()
	mockEvents = map[string]*googleCalendar.Event{}
}

// ClearMockChannels removes all mock calendar notification channels.
func ClearMockChannels() {
	mockMu.Lock()
	defer mockMu.Unlock()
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

// SetMockEventsToNow moves all mock calendar events to the current time.
func SetMockEventsToNow() {
	mockMu.Lock()
	defer mockMu.Unlock()
	now := time.Now().Format(time.RFC3339)
	for _, event := range mockEvents {
		if event == nil {
			continue
		}
		if event.Start != nil {
			event.Start.DateTime = now
		}
		if event.End != nil {
			event.End.DateTime = now
		}
	}
}
