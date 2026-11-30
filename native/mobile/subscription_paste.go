// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"regexp"
	"strings"
)

var telegramSubscriptionLine = regexp.MustCompile("^\\[[0-9.:/ -]+\\] [^\\r\\n]+?: (https?\\\\?://[^\\r\\n]+)$")

// SubscriptionPaste removes chat formatting around one subscription URL.
func SubscriptionPaste(input string) string {
	input = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(input), "\ufeff"))
	line := input
	if parts := telegramSubscriptionLine.FindStringSubmatch(input); parts != nil {
		line = strings.TrimSpace(parts[1])
	}
	for _, scheme := range []string{"https", "http"} {
		if strings.HasPrefix(line, scheme+"\\://") {
			line = scheme + "://" + strings.TrimPrefix(line, scheme+"\\://")
		}
		if strings.HasPrefix(line, scheme+"://") && !strings.ContainsAny(line, "\r\n") {
			return strings.TrimRight(line, "\\")
		}
	}
	return input
}
