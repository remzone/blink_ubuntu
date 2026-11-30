# Каскад подключений Blink

Импортируйте JSON как обычный VPN-профиль в Blink. Порядок элементов в `steps` задаёт порядок попыток. Можно указать от одного до пяти разных каналов.

```json
{
  "schema": "blink.cascade.v1",
  "name": "Vokop",
  "probe_url": "https://vpn.example.com/connection-check",
  "bootstrap_dns": "1.1.1.1",
  "steps": [
    {
      "type": "direct",
      "source": "vless://11111111-1111-4111-8111-111111111111@vpn.example.com:443?security=tls#Vokop"
    },
    {
      "type": "vk_turn",
      "profile": {
        "uuid": "11111111-1111-4111-8111-111111111111",
        "peerHost": "vpn.example.com",
        "peerPort": 56000,
        "vkCallURL": "https://vk.com/call/join/REPLACE_WITH_CALL_ID",
        "streams": 2,
        "dnsServer": "1.1.1.1",
        "expiresAt": 1893456000
      }
    },
    {
      "type": "vk_video",
      "room_url": "https://vk.com/call/join/REPLACE_WITH_VIDEO_CALL_ID",
      "key": "<64 hex characters>"
    },
    {
      "type": "rtc",
      "room_url": "https://meet.example.org/REPLACE_WITH_ROOM",
      "key": "<64 hex characters>"
    },
    {
      "type": "yandex_disk",
      "source": "<Xray JSON profile for the Yandex Disk inbound>"
    }
  ]
}
```

- `direct` принимает обычную ссылку Xray или объект Xray JSON с одним исходящим подключением `proxy`.
- `vk_turn` использует существующий VK TURN с VLESS/KCP. Срок из подписки задаётся в `expiresAt` в Unix-секундах. При запросе CAPTCHA каскад переходит к следующему каналу.
- `vk_video` подключается к серверу olcRTC в комнате VK Calls через дорожку VP8.
- `rtc` подключается к комнате Jitsi через дорожку VP8. Для комнаты с DataChannel укажите `"transport": "datachannel"` в соответствующем шаге и в настройках сервера.
- `yandex_disk` принимает Xray JSON из приватной подписки с одним исходящим подключением `proxy`, VLESS Encryption и XDrive с шаблоном Яндекс Диска. Передайте объект JSON целиком или его строковое представление.

`probe_url` должен отвечать HTTPS 204 без перенаправления. Проверка выполняется через сам канал. Blink переключается при неудачном старте или после трёх неудачных проверок подряд. Если каналы исчерпаны, переподключение начинает список заново. Bootstrap DNS используется для адресов прямого подключения и WebRTC вне VPN. Для TURN действует `dnsServer` его профиля.

Документ содержит VPN-ключи и может содержать OAuth-токен. Храните и передавайте его как другие приватные профили подключения.

WebRTC использует закреплённую версию [olcRTC](https://github.com/ghostlane-project/olcrtc/tree/068c59528961193fa2fc476e7c19601337713236) с лицензией Apache-2.0.
