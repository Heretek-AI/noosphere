// Package frontend exposes embedded source assets that the server renders
// without depending on generated bindata.
package frontend

import _ "embed"

// EnrollOTATemplate is the server-rendered end-user enrollment page.
//
//go:embed templates/enroll-ota.html
var EnrollOTATemplate []byte
