# unifi-os-password-reset

Self-service password reset for local users of a UniFi OS Server, which has no "forgot password" link: a user enters their username, gets a one-time link by mail and sets a new password. Go standard library only, one container, no database.

Not affiliated with or endorsed by Ubiquiti Inc. UniFi is a trademark of Ubiquiti Inc.

## How it works

1. `/`: the user enters a username. The answer is always the same ("if the account exists and has an address, a mail is on its way"), whatever happened.
2. In the background the app logs in to UniFi OS with a service account and looks the user up. Only local users with an e-mail address qualify; owner, super admins, users with system roles and the service account itself are never reset.
3. A token (32 random bytes, only its SHA-256 kept in memory, `TOKEN_TTL`, single use, a new one voids the old) is mailed as a link to `PUBLIC_URL/reset?t=...`.
4. The reset form asks for the password twice (at least 12 characters, 6 distinct, not containing the username or the address's name part). The app sets it through the UniFi OS users API and mails a notice.

Tokens live in memory: a restart voids them. Run one instance.

## Configuration

Environment variables only. `*_FILE` reads the value from a file (use this for secrets).

| Variable | Meaning |
| --- | --- |
| `UNIFI_URL`, `UNIFI_USERNAME`, `UNIFI_PASSWORD(_FILE)` | UniFi OS base URL (https) and service account |
| `UNIFI_CA_FILE` | extra CA bundle (preferred over `UNIFI_INSECURE_TLS=true`, which disables verification) |
| `SMTP_HOST`, `SMTP_PORT` (465), `SMTP_MODE` (`tls`\|`starttls`), `SMTP_USERNAME`, `SMTP_PASSWORD(_FILE)`, `SMTP_FROM`, `SMTP_FROM_NAME` | outgoing mail |
| `PUBLIC_URL` | external https URL, used in the mailed link |
| `SITE_NAME` (`Freifunk München`) | name shown in the page header |
| `LISTEN` (`:8080`), `LANG` (`de` or `en*`) | listener and language (mails and pages) |
| `TOKEN_TTL` (`15m`) | link lifetime |
| `RATE_IP_MAX` (20), `RATE_USER_MAX` (3), `RATE_WINDOW` (`15m`) | rate limits per client IP and per username |
| `MIN_RESPONSE_TIME` (`800ms`) | minimum time of the request form answer, evens out timing |
| `TRUSTED_PROXIES` | comma-separated IPs/CIDRs allowed to set `X-Forwarded-For`. **Set this behind a reverse proxy**: if empty, the proxy address is every client's address and all users share one IP rate limit (a warning is logged at start) |
| `ALLOWED_ROLES` | comma-separated role keys or names; if set, only users whose roles are all listed qualify (default: any `custom_*` role) |
| `LOGO_FILE` | optional SVG, PNG or WebP (up to 512 KiB), shown in the page header and served at `/logo`; read once at start |
| `HSTS` | `true` adds `Strict-Transport-Security` |

`/healthz` answers `ok`; `unifi-os-password-reset healthcheck` probes it (for container health checks). See `compose.example.yaml`.

## Security notes

- **Service account:** create a dedicated local account and give it the least role that may change other users' passwords; do not use an owner account. Keep its password in a secret file. Which role suffices is not documented by Ubiquiti: test with a throwaway user.
- **Reverse proxy:** terminate TLS in front (the app speaks plain HTTP), `TRUSTED_PROXIES` must be set behind a reverse proxy (to the proxy only), and keep the proxy from caching. The token is part of the URL: do not log query strings there. Do not put the page behind SSO (the users cannot log in, which is the point).
- **Roles:** a custom role can carry admin rights, so "custom role" is not "harmless". Unknown boolean flags with `owner`, `admin` or `super` in the key make a user ineligible. Use `ALLOWED_ROLES` (a warning is logged at start if it is empty) to name exactly the roles whose users may reset their password. Users must be marked `only_local_account` by the API; anything unclear is refused.
- **Mail address:** it comes from UniFi, so anyone who can edit a user's address in UniFi can reset that user's password through this app.
- **Per-username limit:** it counts only requests for resettable accounts (unknown names cannot be locked out by guessing), so someone who knows a valid username can throttle that account's mails. IPv6 clients are limited per /64.
- Logs are JSON with an event name and a keyed hash of the username; no tokens, passwords or addresses.
- The UniFi OS users API is undocumented and may change between versions.

## Development

```
go vet ./... && go test -race ./...
docker build -t unifi-os-password-reset .
```

## License

MIT, see `LICENSE`; third-party notices in `THIRD_PARTY_NOTICES.md` and on `/about`.
