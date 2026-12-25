# piru-relay

The sync relay for [Piru](https://kagerou.glass/piru), a dose journal that keeps its data on the
device. Piru has no accounts, so when you sync your own devices or share a journal with someone,
the devices need a place to leave changes for each other while one of them is offline. The relay
is that place. It works like a locked mailbox: it holds messages it cannot read until the other
device picks them up.

- **Piru uses it only once you turn on sync or invite someone to share.** Until then the app
  sends nothing here.
- **Everything personal is encrypted before it leaves your device.** Journal entries, names and
  profile photos can be read only by the devices you chose. The relay cannot read them, and
  neither can whoever runs it.
- **An encrypted message is deleted once every receiving device has picked it up,** and after
  30 days at the latest.
- **What the relay can see is delivery information:** a random id for each device, which id
  sent to which, roughly how large each message is, when it arrived, and the token Apple or
  Google needs to wake the app. While you add a device with a code it can also read that
  device's name, for 10 minutes.
- **A device's id and everything kept with it are deleted after 90 days without use.** Turning
  sync off deletes them at once.
- **The relay writes no IP address to disk or to a log.** Piru's own relay,
  `relay.kagerou.glass`, runs without backups, so nothing outlives these times.

[What the relay sees](#what-the-relay-sees) has the full table.

What Piru's devices say to each other through the relay, for anyone writing another client, is
in [docs/protocol](docs/protocol/README.md).

```mermaid
sequenceDiagram
    participant A as Device A
    participant R as Relay
    participant P as APNs / FCM
    participant B as Device B
    A->>A: seal the change for B's key, pad it to a size bucket
    A->>R: POST /v1/send {to: [B's mailbox], blob}
    R->>R: store one blob and one item per recipient
    R-->>P: wake B (a push with no content)
    P-->>B: wake
    B->>R: GET /v1/inbox
    R->>B: items {id, from, blob}
    B->>B: open with its own key, apply the change
    B->>R: POST /v1/ack {ids}
    R->>R: delete the item, and the blob with its last item
```

One static binary, one SQLite file, no accounts. Go 1.27.1 or later builds it:

```bash
go run ./cmd/piru-relay -data /tmp/piru-relay-dev -host 127.0.0.1:8787
curl -s http://127.0.0.1:8787/v1/health        # {"version":1,"release":"1.2.0","auth":[2],"hosts":["127.0.0.1:8787"]}
```

## Versions

A relay has three version numbers. `GET /v1/health` reports all three, and so does the binary:

```bash
curl -s https://relay.example.org/v1/health    # {"version":1,"release":"1.2.0","auth":[2],"hosts":["relay.example.org"]}
piru-relay -version                            # piru-relay 1.2.0 (protocol 1, auth 1 2)
```

| Field | What it numbers | When it changes |
|---|---|---|
| `version` | The protocol: the endpoints, bodies, answers and signing in [Interface](#interface) | Only when a Piru build made for the current protocol would fail against the new one. Piru refuses a relay whose protocol version it does not know |
| `release` | This program, as MAJOR.MINOR.PATCH, tagged `vX.Y.Z` on the [releases page](https://github.com/kageroumado/piru-relay/releases) | With every release: PATCH for a fix, MINOR for an addition existing clients ignore, MAJOR when a protocol or signature version is dropped |
| `auth` | The signature versions this relay accepts: 1 signs without the relay's name, 2 names it | When a new way to sign is added. Version 1 is on only with `-auth-v1` |

Which Piru works with which relay:

| Piru | Signs with | Relay |
|---|---|---|
| 1.19 and later | `auth` 2 | Release 1.1.0 or later, protocol 1, with `-host` set to the name Piru connects to |
| 1.18 and older | `auth` 1 | Any release, protocol 1; from 1.1.0 only with `-auth-v1` |

A client in a web page needs release 1.2.0 or later, started with `-web-origin` naming its site.

Piru 1.19 and later can use your relay: Settings ▸ Devices & Backup ▸ Server ▸ Your Own. The
app reads `/v1/health` before it switches, and says so if the relay is not a Piru relay, is too
old, or answers to another name.

## Run your own

A relay needs a Linux host with a public name, systemd 247 or later, `curl`, an ssh user with
passwordless `sudo`, and a reverse proxy for TLS. `deploy/` holds a systemd unit, a Caddy site
and a deploy script. Copy the unit and the site to the server and edit them there: the deploy
script refuses a checkout with uncommitted changes.

1. Install Caddy and put `deploy/Caddyfile` in `/etc/caddy/Caddyfile` with your host name in
   place of `relay.example.org`.
2. Install `deploy/piru-relay.service` as `/etc/systemd/system/piru-relay.service` and run
   `sudo systemctl daemon-reload && sudo systemctl enable piru-relay`. Set `PIRU_RELAY_HOST`
   in it to your host name: the relay exits at start without it, and refuses every request
   signed for another name. Set `PIRU_RELAY_STORE_BUDGET` and `PIRU_RELAY_MIN_FREE` to fit your
   disk.
3. From a checkout on a machine with Go and a C compiler (the tests run under the race
   detector): `RELAY_SSH=user@host deploy/deploy.sh`. It runs the tests, builds for
   `linux/amd64` (`RELAY_GOARCH=arm64` for ARM), installs the binary, restarts the service, checks
   `/v1/health` and restores the previous binary if the check fails.
4. Check the name: `curl -s https://relay.example.org/v1/health` lists it under `hosts`.
5. Check that the proxy logs nothing about a failed request:

   ```bash
   sudo systemctl stop piru-relay
   curl -s -o /dev/null -w '%{http_code}\n' https://relay.example.org/v1/health   # 502
   sudo journalctl -u caddy --since '-2 min' | grep -e '/v1/'                      # prints nothing
   sudo systemctl start piru-relay
   ```

Piru syncs through `relay.kagerou.glass` until a person chooses another relay in Settings ▸
Devices & Backup ▸ Server, from Piru 1.19. A debug build also takes one from the launch argument
`-piruRelayURL https://relay.example.org`.

### Flags

Each flag is also read from its environment variable; the flag wins.

| Flag | Env | Default |
|---|---|---|
| `-data` | `PIRU_RELAY_DATA` | required; the directory that holds `relay.db` |
| `-listen` | `PIRU_RELAY_LISTEN` | `127.0.0.1:8787` |
| `-host` | `PIRU_RELAY_HOST` | required; the name clients reach the relay by, such as `relay.example.org` |
| `-auth-v1` | `PIRU_RELAY_AUTH_V1` | off |
| `-web-origin` | `PIRU_RELAY_WEB_ORIGIN` | none: no web page can use the relay |
| `-client-ip-header` | `PIRU_RELAY_CLIENT_IP_HEADER` | none: the socket peer is the caller |
| `-store-budget` | `PIRU_RELAY_STORE_BUDGET` | `6GiB` |
| `-min-free` | `PIRU_RELAY_MIN_FREE` | `4GiB` |
| `-stats-interval` | `PIRU_RELAY_STATS_INTERVAL` | `15m` |
| `-apns-key`, `-apns-key-id`, `-apns-team-id`, `-apns-topic` | `PIRU_RELAY_APNS_*` | APNs off unless all four are set |
| `-fcm-service-account` | `PIRU_RELAY_FCM_SERVICE_ACCOUNT` | FCM off unless set |

- **`-host`** is the relay's name as clients know it: `relay.example.org`, with `:port` unless
  the port is 443 (over plain http, as in a local test, always with the port). Several names
  are separated by commas. A client signs each request for the name it dialed, and the relay
  accepts the request only when that name is one of these. The relay compares the signed name
  with this flag and never with the request's `Host` header, so a proxy in front may rewrite
  `Host` freely. `GET /v1/health` lists the names. **A relay that ran before this flag existed
  needs it set before the new binary is installed**: without it the binary exits, and the
  deploy script puts the previous one back.
- **`-auth-v1`** also accepts requests signed without a name, which Piru 1.18 and older send.
  Such a signature is valid on every relay that accepts them, so leave it off unless those
  builds use your relay. The stats line counts them as `auth_v1`.
- **`-web-origin`** names the sites whose pages may use the relay from a browser, each as
  the browser names it: `https://app.example.org`, with `:port` unless it is the scheme's own,
  and nothing after it. Several are separated by commas. A browser sends a page's signed
  request only to a relay that names the page's site ([Browsers](#browsers)), so a web client
  works with your relay once its site is listed here. `*` allows every site. Name the sites
  instead where you can: the relay's limits count by address, and a page open in many browsers
  sends from each visitor's address, so a site you did not choose could fill the relay through
  its visitors. The stats line counts requests from allowed pages as `web`.
- **`-client-ip-header`** names the header your reverse proxy sets to the caller's address
  (`X-Forwarded-For` from Caddy, `CF-Connecting-IP` behind Cloudflare). The relay rate-limits by
  the last address in it and accepts the flag only with a loopback `-listen`. Whoever can reach
  the listener can write the header, so only the proxy may reach it. With a CDN in front of the
  proxy, name the CDN's header and let only the CDN reach the proxy. A request without a
  readable header is counted as `client_ip_header_unread` in the stats line and shares the
  proxy's own budgets with every other such request, so a count above zero means the proxy sets
  another header. The proxy has to run on the relay's host or in its network namespace.
- **`-store-budget`** is the largest the database may grow, and **`-min-free`** the free space a
  send must leave on the data directory's file system. Past either, a send gets 503. Free
  space is read on Linux, macOS and FreeBSD; elsewhere the budget alone applies.

### Push

A wake push needs the push credentials of the app build that receives it: an APNs key for the
app's bundle id, or a Firebase service account for its Android package. The publisher of that
build holds them. A relay without them runs normally: a device finds new items by long-polling
`GET /v1/inbox?wait=25` while the app is open, and by reading the inbox each time it is opened.

### Memory and flood protection

The relay bounds what it holds; the worst case, every pool full at once, is about 240 MB:

| Holder | Bound | MB |
|---|---|---|
| Arriving bodies | 24 MiB | 25 |
| Sends decoding | 8 × ~3.5 MB (base64 string, blob, SQLite's copy) | 28 |
| Inbox pages | 8 × 4 MiB + encoder buffers | 34 |
| Waiting long-polls | 4,096 × ~20 KB | 80 |
| Nonce cache | 163,840 × ~260 B | 43 |
| Limiter maps, SQLite cache, runtime | | ~30 |

The unit sets `GOMEMLIMIT=320MiB` and `MemoryMax=400M`. Connection floods, TLS floods and
request floods from many addresses are the reverse proxy's or CDN's to absorb. The relay's own
limits cap what one address or one network can cost it.

Every 429, 503 and 401 `"clock"` is counted by reason in the stats line (`journalctl -u
piru-relay`, every `-stats-interval`), so a limit that real users meet shows as a rising
`refused_*` count. Many users behind one shared address share that address's budgets.

**Keep no backup of the data directory.** Everything in it is in transit, and each device holds
the same changes in its own journal. A backup only extends how long sealed data and metadata
exist. After a lost data directory, devices resend what was not acknowledged and catch up from
each other.

## What the relay sees

**Blob contents stay sealed.** A blob is one encrypted change. Each change is encrypted on the
device with a per-change key, wrapped with HPKE to each recipient device. Private keys, journal
contents, Apple and Google accounts, and the person behind a mailbox never reach the relay.

**Join messages are readable.** Adding a device with a code is the key exchange itself, so its
first messages are plain: each device's name, platform, id and public keys, and the journal's
id. What the two devices tell each other after that is sealed between them.

**What it stores**, and for how long:

| Data | Kept |
|---|---|
| Sealed blob, padded by the client to 1, 4, 16, 64, 256 or 1024 KiB | Until every recipient acknowledges it, at most 30 days; 24 hours for a recipient that has never made a request |
| Item: sender and recipient mailbox ids, padded size, expiry time, and its id, which is the arrival time in microseconds and which the recipient reads | With its blob |
| Mailbox: its id (the SHA-256 of a random device key) and the hour of its last request | Until 90 days without a request, or `DELETE /v1/mailbox` |
| Push token, which the relay hands to Apple or Google | With its mailbox |
| Peers: the mailboxes a mailbox sent to (at most 256), with the hour of the last send | 30 days after the last send |
| Last item id of a mailbox, which is an arrival time. Rounded up to the next hour once the mailbox is empty; after items expire unread, within an hour of that | Until about four hours after the mailbox is deleted |
| Join slot: two mailbox ids and up to 8 messages, the first of them readable (see above) | The messages 10 minutes; the two ids 10 more, as a tombstone that keeps a spent code spent |
| Sender's network (IPv4 /24, IPv6 /40) on each item, as a number keyed by a secret drawn at start and held in memory | After a restart the number matches no network |

**In memory only:** rate-limit counters, the nonce replay cache, and the time of each mailbox's
last push. The relay reads the caller's address to rate-limit it and never writes it down.

**Logs:** startup, errors without identifiers, and aggregate counts. A mailbox id, an address, a
push token or a blob never appears in one. `deploy/Caddyfile` keeps no access log and routes
proxy errors away from Caddy's log.

**Pushes carry no content:** APNs gets `{"aps":{"content-available":1}}`, FCM a data message with
no fields. A device is pushed at most once per 10 s, and for items from strangers (senders its
mailbox has not sent to in 30 days) at most once per 5 minutes.

Freed database pages are zeroed (`secure_delete`), so an acknowledged blob leaves `relay.db`.
The write-ahead log beside it (at most 64 MiB) can hold a copy until later writes overwrite it.

## Interface

Protocol version 1 (see [Versions](#versions)). JSON bodies carry bytes as base64url without padding. `wire/` holds what both sides
compute byte for byte, `client/` is the Go client the tests drive, which shows request signing
step by step, and `wire/testdata/relay-auth-vector.json` and `relay-auth-v2-vector.json` are the fixtures the app's
tests pin too.

### Authentication

A device's mailbox id is `base64url(SHA-256(ed25519 public key))`, 43 characters. Every request
except `GET /v1/health` carries:

```
Piru-Key:       <base64url ed25519 public key, 32 bytes>
Piru-Time:      <unix seconds>
Piru-Nonce:     <base64url, 16 random bytes>
Piru-Host:      <the relay's name: host[:port], lower case, no port when it is 443>
Piru-Signature: <base64url ed25519 signature>
```

The signature covers these lines joined by `\n`, with no trailing newline:

```
glass.kagerou.piru.relay.auth.v2
METHOD
/path?query, exactly as sent
Piru-Time
Piru-Nonce, as its base64url text
Piru-Host
lowercase hex SHA-256 of the body
```

- **The signature names its relay.** A mailbox id is the same on every relay, so a request
  that named none could be recorded by one relay and sent to another. A `Piru-Host` that is
  not one of the relay's `-host` names gets 401 `"host"`.
- A request without `Piru-Host` is signed the older way (context `…auth.v1`, no host line)
  and gets 401 unless the relay runs with `-auth-v1`.
- **A client takes the name from the address it dials and from nowhere else.** The health
  answer is written by the relay, so it is only a setup check: a client that signed for a name
  found there, or signed the older way because a relay asked, would give a hostile relay
  signatures made out to another one.

- The first authenticated request creates the mailbox. One address creates at most 30 an hour.
- A time more than 300 s behind or 2 s ahead of the relay's clock gets 401 `"clock"` with
  `Piru-Server-Time`. The client stores the offset, signs later requests with it, and re-signs
  the refused request once.
- A nonce seen in the last 303 s is refused. The nonce cache is in memory, so a request signed
  no later than 2 s after the process started gets 503 with `Retry-After`.
- A public key of small order is refused with 401.

### Browsers

A client that runs in a web page signs requests as any other does. The browser adds an
`Origin` header, and sends the request only after the relay has answered a preflight
(`OPTIONS` on the same path) that allows it. A relay started with
[`-web-origin`](#flags) answers pages of the sites it names:

| Header in the answer | Value |
|---|---|
| `Access-Control-Allow-Origin` | The page's origin, or `*` on a relay that allows every site |
| `Access-Control-Expose-Headers` | `Piru-Server-Time, Retry-After` |
| `Access-Control-Allow-Methods`, on a preflight | `GET, POST, PUT, DELETE` |
| `Access-Control-Allow-Headers`, on a preflight | `Piru-Key, Piru-Time, Piru-Nonce, Piru-Host, Piru-Signature, Content-Type` |
| `Access-Control-Max-Age`, on a preflight | `86400` |

- Every answer to an allowed page carries the first two, a 401, 429 or 503 included, so the
  page can read `Piru-Server-Time` and `Retry-After`.
- A preflight is answered with 204 and is not counted against the address's limit: a browser
  shows its page a refused preflight as a network failure with no status, so a 429 comes on
  the request itself, where the page can read it. A browser keeps a preflight's answer per
  address, query included, so a long-poll that repeats the same `after` asks once.
- A page of any other site gets no such header, and its preflight is refused (405).
- An answer the reverse proxy makes itself, such as a 502 while the relay restarts, carries
  none of these headers, and the page sees a network failure.
- The relay sets no cookie and reads none. `Piru-Host` is still the relay's name, taken from
  the address the page dials.
- A browser has no push token to register. A page reads its inbox by long-polling while it is
  open, and on opening.

### Endpoints

| Method and path | Body | Answer |
|---|---|---|
| `GET /v1/health` | | `{"version":1,"release":"1.2.0","auth":[2],"hosts":["relay.example.org"]}`: the protocol version, the relay's release, the signature versions accepted and the relay's names |
| `POST /v1/send` | `{"to":[mailbox…],"blob":b64}` | `{}` · `{"full":[mailbox…]}` · 413 · 429 · 503 · 507 |
| `GET /v1/inbox?wait=0…25&after=<id>` | | `{"items":[{"id","from","blob"}]}` · 503 |
| `POST /v1/ack` | `{"ids":[…]}` | 204 |
| `PUT /v1/push` | `{"platform":"apns"\|"fcm","token","sandbox":bool}` | 204 |
| `DELETE /v1/push` | | 204 |
| `DELETE /v1/mailbox` | | 204 |
| `POST /v1/join/{slot}` | `{"msg":b64}` | 204 · 409 · 413 · 429 · 503 |
| `GET /v1/join/{slot}?after=n&wait=0…25` | | `{"msgs":[{"n","from","msg"}]}` · 409 · 503 |
| `DELETE /v1/join/{slot}` | | 204 · 409 |

- **Send.** `to` holds 1 to 32 mailbox ids. The relay stores one copy of the blob and an item
  per recipient. A blob is exactly 1, 4, 16, 64, 256 or 1024 KiB. The answer names in `full` the
  recipients that had no room: they did not get the item, and the client resends to them alone.
  507 means no recipient had room and nothing was stored.
- **Inbox.** Items come oldest first, at most 64 or 4 MiB a page. `after` keeps the items whose
  id sorts after it. `wait` long-polls up to that many seconds when nothing matches.
- **Item ids** are 16 decimal digits that rise within a mailbox. A client treats one as an
  opaque ordered cursor.
- **Ack** deletes the named items from the caller's mailbox.
- **Push.** All three fields are required; an APNs token is hex. `sandbox` picks
  Apple's sandbox or production host for that token.
- **Mailbox.** `DELETE` removes the mailbox, its items and its push token.
- **Join slots** carry the handshake that adds a device. `slot` is 43 base64url characters, a
  hash of the code the two devices share. A slot lives 10 minutes from its first message and
  holds 2 senders and 8 messages of at most 16 KiB. `DELETE` spends it. A slot that is spent,
  expired or held by two other mailboxes gets 409.
- **Retry.** 429 carries `Retry-After: 60`. 503 carries `Retry-After`: storage is full or the
  caller's network is over its share (300 s), the nonce cache is full (60 s), the relay is busy
  (5 s), or it restarted after the request was signed.

### Limits

| | |
|---|---|
| Mailbox | 256 MiB and 20,000 items waiting |
| Strangers' part of a mailbox | Half, shared by every sender the mailbox has not sent to in 30 days; one network at most 64 MiB and 5,000 items |
| Requests | A burst of 120, then 600 a minute, per mailbox and per address |
| Sends | 120 a minute per mailbox and per address |
| Join requests | 60 a minute per mailbox and per address |
| Stored per address per UTC day | 256 MiB; a send is charged its blob plus 1 KiB per recipient |
| Long-polls waiting | 4 per mailbox, 64 per address, 128 per network, 4,096 in all |
| Uploads | 2 bodies at once per address, 3 MiB per network; a body arrives within 5 s plus its length at 64 KiB/s |
| Once the database is half of `-store-budget` | A network may hold at most the budget divided by (networks holding anything + 1) |

An address is an IPv4 address or an IPv6 /48. Its network, the IPv4 /24 or IPv6 /40, gets four
times the per-address request, send and join rates and daily bytes. The counters live in memory,
so a restart resets the day's bytes.

## Tests

```bash
go test -race ./...
deploy/install_test.sh
```

The relay tests run a real server over HTTP with the Go client and an injectable clock.

## License

The program is GPL-3.0-only, like Piru. The protocol description in `docs/protocol` is
CC BY 4.0 and its test vectors are CC0, and anyone may implement the protocol under any
license ([details](docs/protocol/README.md#license)).
