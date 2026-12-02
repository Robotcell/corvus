---
description: "Get notified in Slack, Discord, Teams, Telegram, Mattermost or a webhook when Corvus detects attacks, latency, traffic spikes or certificate problems."
---

# Alerts

Corvus watches for problems and attacks and notifies your team chat.

![Alerts](../img/alerts.png){ .shot }

## 1. Add a channel

Open **Alerts → Channels → Add channel** and pick the type:

| Type | What you need |
|---|---|
| Slack | Slack app → enable *Incoming Webhooks* → pick a channel → copy the Webhook URL |
| Mattermost | *Integrations* → add an *Incoming Webhook* → copy the URL |
| Discord | Channel settings → *Integrations* → *Webhooks* → *New Webhook* → copy the URL |
| Microsoft Teams | Channel → *Workflows* → "Post to a channel when a webhook request is received" → copy the URL |
| Telegram | Bot token from @BotFather, and the `chat_id` of the chat you invited the bot to |
| Webhook | Any URL that accepts JSON `POST`. With a secret, requests carry an HMAC signature (`X-Corvus-Signature`) |

### Webhook format

A webhook channel sends a `POST` with `Content-Type: application/json` and `User-Agent: corvus-alerts`.
The body is one JSON object:

```json
{
  "source": "corvus-sentinel",
  "rule": "error_rate",
  "severity": "critical",
  "status": "firing",
  "title": "5xx error rate spike · app.example.com",
  "text": "Error rate over the last 5 min is 12.5% (50 of 400 requests returned 5xx). Check the backend.",
  "fields": { "Host": "app.example.com", "5xx": "12.5%", "Threshold": "5%" },
  "labels": { "rule": "error_rate", "key": "app.example.com" },
  "link": "https://corvus.example.com/traffic",
  "time": "2025-01-01T12:00:00Z"
}
```

- `severity` is `info`, `warning` or `critical`; `status` is `firing`, `resolved` or `test`.
- `fields` maps a label to a value; the labels are in the alert language of the global alert settings.
- `labels` is `null` for **Send test** messages (`rule` is `test`, `severity` `info`, `status` `test`).
- `link` is empty when no **Console URL** is set. `time` is RFC 3339 in UTC.
- A resolved alert's `title` starts with the localized "Resolved · " prefix.

If the channel has a secret, two more headers are added:

- `X-Corvus-Timestamp`: Unix time in seconds.
- `X-Corvus-Signature`: `sha256=` followed by the hex HMAC-SHA256 of `<timestamp>.<raw body>`, with the secret as key.

To verify a request, compute the HMAC over the timestamp, a dot and the body **exactly as received**
(before parsing the JSON), compare it with the header in constant time, and reject old timestamps
(for example older than 5 minutes) to stop replays:

```python
import hashlib, hmac, time

def verify(secret: bytes, timestamp: str, body: bytes, signature: str) -> bool:
    if abs(time.time() - int(timestamp)) > 300:
        return False
    mac = hmac.new(secret, timestamp.encode() + b"." + body, hashlib.sha256).hexdigest()
    return hmac.compare_digest("sha256=" + mac, signature)
```

Choose the **Minimum severity** and, if you like, only some rules. Click **Send test** to check the
connection.

Alerts are sent directly to the destination (proxy environment variables such as `HTTPS_PROXY` are
not used). Destinations on the Corvus host itself (loopback, link-local such as cloud metadata) are
refused; private network addresses are allowed for self-hosted Mattermost and similar.

## 2. Detection rules

**Detection rules** lists what Corvus watches. Each rule can be turned off and has its own
threshold.

| Rule | Fires when |
|---|---|
| 5xx error rate | A host's share of 5xx responses exceeds the threshold |
| Latency (p95) | A host's p95 response time exceeds the threshold |
| Traffic spike | Requests per second jump to a multiple of the 1-hour average |
| Rate-limit surge | Many requests of a host are rate-limited |
| Exploit attempts | Many attack patterns are detected or blocked on a host |
| Security events | Many security-rule and body-inspection detections on a host |
| Repeated attack source | One IP triggers detections again and again, failed sign-ins on login pages included (the alert shows the IP; **Ban for 24 h** is one click) |
| Possible scanner | One IP gets many 4xx responses in a short time |
| Access queue backlog | The number of waiting visitors reaches the threshold |
| Cache DB disconnected | The access-queue store can't be reached |
| Certificate expiring / issuance failed | A certificate expires soon or its renewal failed |
| Deployment failed | The gateway rejected a configuration |
| Admin login failures | Many failed sign-ins to the console |
| Under attack | [Under attack mode](../security/challenge.md) turned on or off automatically |

**Global settings**: how often to repeat while a problem persists, whether to send a message when it
clears, the alert language, and the **Console URL** used for links in messages.

## History

**History** keeps every alert with its state (*Firing*, *Resolved*) and delivery result. Active
alerts are also shown at the top of the dashboard.

A failed delivery is retried twice (after 5 and 30 seconds; a `429` response's `Retry-After` is
followed, up to 2 minutes). Other `4xx` answers, such as a wrong URL or token, are not retried. If
no channel received a firing alert, it is sent again while it is still firing: 2 minutes after the
failed delivery, or later if the service asked for that with `Retry-After`. The history shows the
first failed delivery and the one that gets through, not every retry.

A failed delivery shows only the HTTP status (for example `HTTP 404`) or the connection error with
the destination's host name. The path of the webhook URL, which holds its secret, and the response
body of the receiving service are never shown.
