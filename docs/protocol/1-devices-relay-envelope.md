# 1. Devices, the relay, and the sealed envelope

A device's keys and ids, how a client uses the relay, the envelope every payload travels in,
and the kinds of payload. The relay's endpoints, headers and limits are in the
[relay README](../../README.md#interface).

## Conventions

These hold in every part.

- `‖` joins byte strings. A context string is ASCII. Where one is written with `\n`, that line
  feed (`0x0A`) is its last byte.
- Integers in a byte layout are unsigned and big-endian. `lp(x)` is the length of `x` as 8
  bytes, then `x`.
- A UUID in a byte layout is its 16 bytes in the order its text shows them.

| Encoding | Where | Form |
|---|---|---|
| base64url | relay JSON and headers, mailbox ids, statement ids, link fields | RFC 4648 §5, no padding |
| base64 | bytes in any JSON a client seals, signs or posts to a join slot | RFC 4648 §4, with `=` padding |

Write the form the table gives. Most readers refuse the other.

**Canonical JSON** is the form of every payload that is hashed or signed, except a link
notice (part 5):

- UTF-8, no whitespace, keys in ascending byte order, each key once;
- an absent field is left out, and `null` never appears;
- a string escapes `"` as `\"`, `\` as `\\`, and the characters below U+0020 as `\b`, `\f`,
  `\n`, `\r`, `\t` or `\u00xx` (lower-case hex). Everything else, `/` included, is written as
  its UTF-8 bytes. Text is not normalized;
- an integer is decimal, with a `-` when negative and no leading zero, fraction or exponent;
- a UUID is 36 characters, upper-case hex, `8-4-4-4-12`;
- bytes are base64.

A receiver decodes a canonical payload, encodes it again by these rules, and drops it unless
the bytes are equal. An unknown key, another key order or a lower-case UUID therefore makes a
payload invalid. `JSON.stringify` writes this form for an object whose keys were inserted in
sorted order; integers here can exceed 2^53.

**Plain JSON** is every container that is not signed: key order is free, unknown keys are
ignored, a UUID reads in either case. Piru writes `/` as `\/` in these.

**Kinds.** A value that is one of several kinds is an object with one key, the kind, whose
value is an object holding the content under `_0`: `{"batch":{"_0":{…}}}`.

**Signatures** are Ed25519 (RFC 8032) over `context ‖ 0x0A ‖ payload`. Piru's are randomized,
so a client verifies a signature and never compares two.

**HKDF** is HKDF-SHA256 (RFC 5869) with 32 bytes of output. An empty salt is the RFC's
default.

**Names** of devices and people hold no control characters, bidirectional controls or
invisible characters (Unicode format and default-ignorable characters, the Hangul fillers,
the blank braille cell), no whitespace at either end, and at most 60 characters (grapheme
clusters) and 120 bytes of UTF-8. A device name in a statement is at most 64 bytes. Piru
cleans a name it receives in a link, a card or a hello to this form and refuses one that
comes out empty. In a join (part 6) a name that is not already in this form is refused.

## A device's keys and ids

| Key | Algorithm | Used for |
|---|---|---|
| Signing key | Ed25519, 32-byte public key | relay requests, batches, every signed statement |
| Agreement key | X25519 (RFC 7748), 32-byte public key | sealing envelopes to the device and opening them |

Both are random and never leave the device. A device that loses its sync state draws new keys.

```
device id  = SHA-256("glass.kagerou.piru.sync.device.v1\n" ‖ signing public key)[0..16]
             with byte 6 = (byte 6 & 0x0F) | 0x40 and byte 8 = (byte 8 & 0x3F) | 0x80
mailbox id = base64url(SHA-256(signing public key))                          43 characters
```

For the signing key `79b5562e…ad049664` of the relay authentication vector the device id is
`574AB631-A649-48C9-A557-EEDD18659CDC`.

A client must derive its device id this way: a journal's owner admits a reader's device only
under the id its signing key gives. Where device ids are ordered, they compare as their 16
bytes.

### Signature contexts

| Context | Payload | Signed by |
|---|---|---|
| `glass.kagerou.piru.relay.auth.v2` | the request lines below | the mailbox's key |
| `glass.kagerou.piru.sync.batch.v1` | a change batch (part 3) | the device that made the changes |
| `glass.kagerou.piru.sync.reconcile.v1` | a catch-up message (part 3) | the sending device |
| `glass.kagerou.piru.sync.membership.v1` | a membership statement (part 2) | a device, or a journal's admission key |
| `glass.kagerou.piru.sync.links.v1` | a links statement (part 5) | an owner device |
| `glass.kagerou.piru.sync.accept.v1` | an accept's fields (part 5) | the device that accepts an invite |
| `glass.kagerou.piru.sync.linked.v1` | a link notice (part 5) | a reader's device |
| `glass.kagerou.piru.sync.pairing-rotation.v1` | a pairing key rotation (part 4) | an owner device |
| `glass.kagerou.piru.sync.join.v1` | a join welcome (part 6) | the device that admits a new one |

## Using the relay

### The relay's name

Every request is signed for the relay's name, sent as `Piru-Host`. A client takes the name
from the address it dials, never from anything the relay says. It is `host[:port]`: lower-case
ASCII, no trailing dot, an international name in its `xn--` form, the port left out when it is
443 and named otherwise. The
`canonical_host` cases of `relay-auth-v2-vector.json` list accepted and refused spellings.

Piru's relay is `relay.kagerou.glass`. Mailboxes exist per relay, so two devices that sync and
two people who share use the same one.

Before using any other relay, a client sends one unsigned `GET /v1/health` and goes on only
when `version` is `1`, `auth` contains `2`, and `hosts` contains the name it dials.

### Signing a request

The signed bytes are seven lines joined by `0x0A`, with none after the last:

| Line | Value |
|---|---|
| context | `glass.kagerou.piru.relay.auth.v2` |
| method | `GET`, `POST`, `PUT` or `DELETE` |
| target | the path and query, byte for byte as sent: `/v1/inbox?wait=25` |
| time | unix seconds, decimal |
| nonce | the base64url text of 16 random bytes |
| host | the relay's name |
| body hash | lower-case hex SHA-256 of the body as sent, of zero bytes when there is none |

- Every try is signed afresh with a new nonce: the relay refuses a nonce it has seen.
- A client never follows a redirect. It would carry the signed request to a host the relay
  names.
- **401 with `{"error":"clock"}`** carries `Piru-Server-Time`. The client adds the difference
  to its clock for that relay from then on and sends the request once more.
- **429 and 503** carry `Retry-After` in seconds.

### Mailboxes

The key that signs a request is the key whose mailbox it reads or writes. The first signed
request from a key creates its mailbox. An item sent to a mailbox that has never made a
request is kept for 24 hours, not 30 days, so a client reads its inbox once as soon as it has
its keys and before it gives them to anyone.

**Sending.** One sealed envelope names at most 32 recipients. `POST /v1/send` with
`{"to":[mailbox ids],"blob":"<base64url>"}` answers `{}`, or `{"full":[mailbox ids]}` naming
the recipients that did not get it. Those are sent a new envelope later; a recipient that got
the item is not sent it twice. A client sends from its own device mailbox, signing with its
device signing key.

**Reading.** `GET /v1/inbox?wait=W` returns the oldest page, and `&after=<id>` the items after
one. `W` is 0 to 25 seconds of long-polling. For each item `{"id","from","blob"}` a client:

1. opens the envelope (below). One that is malformed, damaged or names no wrap for this
   device is acknowledged and dropped;
2. leaves the item unacknowledged when it does not hold the sender's keys yet, and tries again
   on later reads. The record that introduces the sender may still be on its way. Piru gives
   up on such an item after 7 days;
3. requires the sender to be a device that a record it holds lists and has not removed (the
   membership records of parts 2 and 5, and the devices a links record lists), and `from` to
   be the mailbox id of that sender's signing key. Otherwise the item is dropped;
4. takes the payload, then acknowledges with `POST /v1/ack` and `{"ids":[…]}`.

A client acknowledges what it cannot read or does not know. Left alone, it would come back on
every read for 30 days.

A client that turns sync off sends `DELETE /v1/mailbox`.

## The sealed envelope

Everything one device sends another is one payload in one sealed envelope. For `n` recipients:

| Offset | Size | Field |
|---|---|---|
| 0 | 8 | ASCII `PIRUSYNC` |
| 8 | 1 | version, `0x01` |
| 9 | 16 | sender device id |
| 25 | 1 | recipient count `n`, 1 to 32 |
| 26 + 96·i | 16 | recipient i: device id |
| 42 + 96·i | 32 | recipient i: HPKE encapsulated key |
| 74 + 96·i | 48 | recipient i: the content key, sealed |
| 26 + 96·n | 4 | body length `L` |
| 30 + 96·n | L | body: nonce (12) ‖ ciphertext ‖ tag (16) |
| 30 + 96·n + L | to the end | zero bytes |

The whole envelope is the smallest of 1,024, 4,096, 16,384, 65,536, 262,144 and 1,048,576
bytes that holds it. The relay refuses any other length.

| Part | Primitive |
|---|---|
| Compression | raw DEFLATE (RFC 1951), no zlib header or checksum |
| Body | ChaCha20-Poly1305 (RFC 8439) under a random 32-byte content key, new for every envelope |
| Wrap | HPKE (RFC 9180), mode `auth` (`0x02`), DHKEM(X25519, HKDF-SHA256) (`0x0020`), HKDF-SHA256 (`0x0001`), ChaCha20-Poly1305 (`0x0003`) |
| HPKE `info` | `glass.kagerou.piru.sync.envelope.v1`, no line feed |

```
body AAD   = "PIRUSYNC" ‖ 0x01 ‖ sender id ‖ n ‖ recipient id 0 ‖ … ‖ recipient id n−1
             ‖ L (u32) ‖ total envelope length (u32)
sealed key = SetupAuthS(pkR = recipient's agreement key, info, skS = sender's agreement key)
             .Seal(aad = SHA-256(body), plaintext = content key)
```

- The payload is 1 to 4,194,304 bytes before compression. A recipient id appears once.
- A receiver stops inflating past 4,194,304 bytes.
- The sender id in the header is only a lookup key. The wrap proves the sender: it opens only
  with the agreement key the receiver holds for that id.

A receiver checks the length, the magic, the version, the counts and the zero padding before
it uses any key.

## The payload

The bytes inside an envelope are UTF-8 JSON: one object with one kind.

| Kind | Content | From, to |
|---|---|---|
| `batch` | a signed change batch (part 3) | a device, to the journal's other devices and its readers' devices |
| `reconcile` | a signed catch-up message (part 3) | a device, to one device |
| `membership` | a membership record (part 2) | a device, to the journal's other devices and its readers' devices |
| `links` | a links record or one reader's part of it (part 5) | an owner device, to the owner's devices and each reader's devices |
| `welcome` | a signed join welcome (part 6) | the admitting device, to the new one |
| `linked` | a signed link notice (part 5) | a reader's device, to its owner's other devices |
| `leave` | `{"journal","person"}` (part 5) | a reader's device, to the owner's devices |
| `rotation` | a pairing key rotation (part 4) | an owner device, to linked people's devices |
| `pairings`, `acknowledged` | pairing state (part 4) | an owner device, to the owner's other devices |
| `depart` | `{"journal"}` | a device leaving its journal, to the journal's other devices, which sign its removal |

- **The kind must be the first bytes.** A receiver reads a payload as a control payload only
  when it begins exactly `{"membership":`, `{"links":`, `{"welcome":`, `{"linked":`,
  `{"leave":`, `{"rotation":`, `{"pairings":`, `{"acknowledged":` or `{"depart":`. Anything
  else is read as `batch` or `reconcile`, so a control payload written with a space after the
  brace is refused.
- **`batch` and `reconcile`** hold `{"device","payload","signature"}`: the signing device, the
  canonical JSON in base64, and the signature over it. The signature says who made a batch,
  not the envelope's sender.
- `leave`, `depart`, `pairings` and `acknowledged` carry no signature. They are taken only
  from the sender that the envelope and the relay authenticated.
- Within one read, a receiver takes control payloads before batches, so a removal takes effect
  before anything more is sealed to the removed device.

A client can seal to a device that is in no record it holds when it has the device's id and
both keys from somewhere it trusts. Part 6 does this for a welcome.

## Test vectors

- `relay-auth-v2-vector.json`: one key, three signed requests with their exact signed bytes,
  and the relay name cases.
- `sync-interop-vectors.json`: two devices' keys and one envelope sealed in each direction,
  with the batch payload inside each. A client opens both, verifies the batch signatures, and
  checks that decoding and encoding either payload gives the same bytes. The device ids in
  this file are fixed test values, not derived from the keys.

Sealing is randomized, so a client tests its own by opening what it sealed and by having Piru
open it.
