package share

import (
	"net/url"
	"strings"
)

// WebSocketTLSName extracts the HTTP host's name for implicit WSS SNI.
func WebSocketTLSName(host string) string {
	if host == "" || strings.ContainsAny(host, "/\\?#@, \t\r\n") {
		return ""
	}
	u, err := url.Parse("//" + host)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
