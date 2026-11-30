package mobile

import (
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

var telegramProxyHostname = regexp.MustCompile(`^[a-zA-Z0-9](?:[a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?$`)

// NormalizeTelegramProxy validates and canonicalizes an MTProto app link.
func NormalizeTelegramProxy(link string) (string, error) {
	invalid := errors.New("invalid Telegram proxy link")
	if len(link) > 2048 || strings.Contains(link, "#") {
		return "", invalid
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "tg" || u.Host != "proxy" || u.User != nil || u.Path != "" {
		return "", invalid
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) != 3 || len(q["server"]) != 1 || len(q["port"]) != 1 || len(q["secret"]) != 1 {
		return "", invalid
	}
	host := q.Get("server")
	if net.ParseIP(strings.Trim(host, "[]")) == nil &&
		(!telegramProxyHostname.MatchString(host) || strings.Contains(host, "..")) {
		return "", invalid
	}
	port, err := strconv.Atoi(q.Get("port"))
	if err != nil || port < 1 || port > 65535 {
		return "", invalid
	}
	secret, err := hex.DecodeString(q.Get("secret"))
	if err != nil || len(secret) < 16 || len(secret) > 270 {
		return "", invalid
	}
	q.Set("port", strconv.Itoa(port))
	u.RawQuery = q.Encode()
	return u.String(), nil
}
