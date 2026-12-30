// SPDX-License-Identifier: GPL-3.0-only
package mobile

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"strings"

	rtcmobile "github.com/openlibrecommunity/olcrtc/mobile"
	rtcclient "github.com/openlibrecommunity/olcrtc/pkg/olcrtc/client"
)

type rtcProtector struct{ Protector }

func (p rtcProtector) Protect(fd int) bool { return p.Protector.Protect(int64(fd)) }

func startCascadeRTC(lifetime, attempt context.Context, dns string, step cascadeStep, policy *RoutingPolicy, sink PacketWriter, protector Protector) (*Engine, func(), error) {
	var secret [32]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return nil, nil, errors.New("could not protect local RTC proxy")
	}
	username, password := hex.EncodeToString(secret[:16]), hex.EncodeToString(secret[16:])
	cfg := rtcclient.Config{
		Provider: "jitsi", Transport: "vp8channel", RoomURL: step.RoomURL, KeyHex: step.Key,
		LocalAddr: "127.0.0.1:0", SOCKSUser: username, SOCKSPass: password,
		DNSServer: net.JoinHostPort(dns, "53"), EndOnEmptyRoom: true,
	}
	if step.Type == "telemost" || step.Type == "wbstream" {
		cfg.Provider = step.Type
		if step.Type == "wbstream" {
			cfg.RoomURL = strings.TrimPrefix(step.RoomURL, "https://stream.wb.ru/room/")
		}
	}
	if step.Type == "vk_video" {
		cfg.Provider, cfg.Transport = "vkcalls", "vp8channel"
	} else if step.Transport == "datachannel" {
		cfg.Transport = "datachannel"
	}
	runtime := rtcmobile.New()
	runtime.SetProtector(rtcProtector{protector})
	// The upstream logger uses the process-wide standard log. The carrier may
	// include the room URL there. Core diagnostics use Xray's separate logger.
	logOutput := log.Writer()
	log.SetOutput(io.Discard)
	ctx, cancel := context.WithCancel(lifetime)
	ready := make(chan string, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = rtcclient.New(cfg).RunWithAddress(ctx, func(addr string) {
			select {
			case ready <- addr:
			default:
			}
		})
	}()
	stop := func() {
		cancel()
		<-done
		runtime.SetProtector(nil)
		log.SetOutput(logOutput)
	}
	select {
	case <-attempt.Done():
		return nil, stop, attempt.Err()
	case <-done:
		return nil, stop, errors.New("WebRTC transport stopped before start")
	case addr := <-ready:
		host, portText, err := net.SplitHostPort(addr)
		if err != nil || host != "127.0.0.1" {
			return nil, stop, errors.New("invalid local WebRTC proxy address")
		}
		port, err := strconv.Atoi(portText)
		if err != nil || port < 1 || port > 65535 {
			return nil, stop, errors.New("invalid local WebRTC proxy port")
		}
		raw, err := json.Marshal(map[string]any{
			"log": map[string]any{"loglevel": "none"},
			"outbounds": []any{map[string]any{
				"tag": "proxy", "protocol": "socks", "settings": map[string]any{
					"servers": []any{map[string]any{
						"address": host, "port": port, "users": []any{map[string]string{"user": username, "pass": password}},
					}},
				},
			}},
		})
		if err != nil {
			return nil, stop, err
		}
		e, err := startRoutedConfig(raw, policy, sink, protector)
		return e, stop, err
	}
}
