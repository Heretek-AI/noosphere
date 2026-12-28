// Package loadtest provides a stub for the calendar load-test harness.
package loadtest

import "net/http"

// Configure prepares the calendar load-test HTTP handler.
func Configure(dbFileName string) (http.Handler, error) {
	return http.NotFoundHandler(), nil
}

// Close releases resources held by the load-test harness.
func Close() error {
	return nil
}
