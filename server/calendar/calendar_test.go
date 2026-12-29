package calendar

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Heretek-AI/noosphere/server/fleet"
	"github.com/stretchr/testify/require"
)

func newMockCalendar(t *testing.T, email string) *GoogleCalendar {
	t.Helper()
	t.Cleanup(func() {
		ClearMockEvents()
		ClearMockChannels()
	})
	g := NewGoogleCalendar(&GoogleCalendarConfig{
		Context: context.Background(),
		IntegrationConfig: &fleet.GoogleCalendarIntegration{
			ApiKey: fleet.GoogleCalendarApiKey{Values: map[string]string{
				fleet.GoogleCalendarEmail: MockEmail,
			}},
		},
		ServerURL: "https://fleet.example.com",
	}).(*GoogleCalendar)
	require.NoError(t, g.Configure(email))
	return g
}

func genTestBody(body string) fleet.CalendarGenBodyFn {
	return func(bool) (string, bool, error) { return body, true, nil }
}

func TestMockCalendarEventLifecycle(t *testing.T) {
	g := newMockCalendar(t, "user@example.com")
	date := time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)
	event, err := g.CreateEvent(date, genTestBody("maintenance body"), fleet.CalendarCreateEventOpts{})
	require.NoError(t, err)
	require.NotEmpty(t, event.UUID)
	require.Equal(t, "user@example.com", event.Email)
	require.False(t, event.StartTime.Before(date))
	require.Equal(t, 30*time.Minute, event.EndTime.Sub(event.StartTime))
	require.Equal(t, 1, MockChannelsCount())
	mockEvents := ListGoogleMockEvents()
	require.Len(t, mockEvents, 1)

	var data map[string]string
	require.NoError(t, json.Unmarshal(event.Data, &data))
	require.NotEmpty(t, data["id"])
	require.NotEmpty(t, data["channel_id"])

	newETag, err := g.UpdateEventBody(event, genTestBody("updated body"))
	require.NoError(t, err)
	require.NotEmpty(t, newETag)
	for _, ev := range ListGoogleMockEvents() {
		require.Equal(t, "updated body", ev.Description)
	}

	eventStart := event.StartTime
	ClearMockEvents()
	recreated, updated, err := g.GetAndUpdateEvent(event, genTestBody("replacement body"), fleet.CalendarGetAndUpdateEventOpts{UpdateTimezone: true})
	require.NoError(t, err)
	require.True(t, updated)
	require.Equal(t, event.UUID, recreated.UUID)
	require.True(t, recreated.StartTime.After(eventStart))
	require.Equal(t, 1, MockChannelsCount())
	require.Len(t, ListGoogleMockEvents(), 1)

	require.NoError(t, g.DeleteEvent(recreated))
	require.Empty(t, ListGoogleMockEvents())
	require.NoError(t, g.StopEventChannel(recreated))
	require.Equal(t, 0, MockChannelsCount())
}

func TestMockCalendarDayEnded(t *testing.T) {
	g := newMockCalendar(t, "user@example.com")
	// 16:45 leaves too little room for a 30-minute event before 17:00.
	date := time.Date(2030, 1, 2, 16, 45, 0, 0, time.UTC)
	_, err := g.CreateEvent(date, genTestBody("body"), fleet.CalendarCreateEventOpts{})
	require.ErrorAs(t, err, new(fleet.DayEndedError))
}
