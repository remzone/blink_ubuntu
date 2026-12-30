package share

import "testing"

func TestWebSocketCDNLinkPreservesHostPathAndTLS(t *testing.T) {
	profile, err := ParseSingle("vless://11111111-1111-4111-8111-111111111111@192.0.2.10:443?type=ws&security=tls&host=cdn.example.test&path=%2Fws%3Fed%3D2048&allowInsecure=0&x-durev-fixed=1&x-durev-type=cdn")
	if err != nil {
		t.Fatal(err)
	}
	stream := profile.StreamSetting
	if stream.WSSettings.Host != "cdn.example.test" || stream.WSSettings.Path != "/ws?ed=2048" {
		t.Fatal("WebSocket host or path was changed")
	}
	if stream.TLSSettings.ServerName != "cdn.example.test" || stream.TLSSettings.AllowInsecure {
		t.Fatal("WebSocket CDN TLS name or verification is wrong")
	}
}
