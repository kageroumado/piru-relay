# The Piru sync protocol

How [Piru](https://kagerou.glass/piru) devices sync a journal and how two people share one,
written so that another program can do the same and interoperate with Piru. It describes what
Piru 1.19 sends and accepts through a relay that speaks protocol 1.

The relay stores and forwards sealed bytes. Its own interface is in the
[relay README](../../README.md#interface). Everything here happens between clients, inside
what the relay cannot read.

This is a reference to skim: the formats, the constants, and the rules a peer has to follow
for Piru to accept what it sends. How Piru schedules, retries and stores is in its source,
which the parts name where they leave a detail there.

| Part | Defines |
|---|---|
| [1. Devices, the relay, and the sealed envelope](1-devices-relay-envelope.md) | conventions, a device's keys and ids, using the relay, the envelope, the kinds of payload |
| [2. The membership record](2-membership.md) | the signed record of a journal owner's devices |
| [3. Changes, batches, merge and catch-up](3-changes.md) | records on the wire, how edits merge, how two devices catch up, the fields of a dose |
| [4. People and pairing](4-pairing.md) | a person's identity, the invite link, the mailboxes between two people |
| [5. Linked people](5-sharing.md) | sharing a journal with a paired person, and both flows as numbered steps |
| [6. Joining a device with a code](6-joining.md) | adding a device to a journal's own devices |

A client whose people pair and share with Piru users, one device per person, needs parts 1, 4
and 5, the single-device section of part 2, and part 3. Part 6 is for a client that becomes
one of a journal's own devices.

## A client in a web page

- **The relay must name the page's site.** A browser sends a page's requests only to a relay
  started with that site in `-web-origin`
  ([relay README, Browsers](../../README.md#browsers)).
- **Keys** are made in the browser and kept there: an Ed25519 and an X25519 key per device,
  and an X25519 pairing key per person. A browser whose storage is cleared comes back as a
  new device and a new person, and pairs again.
- **Platform.** A client in a web page writes `Web` as its platform.
- **Invite links.** A page shows its own invites in the `https://kagerou.glass/piru/pair#…`
  form so that Piru opens them, and takes a Piru invite when its user pastes the link.
- **No push.** A page reads its mailboxes when it opens and long-polls while it is open.
- **Primitives.** Ed25519, X25519, SHA-256 and HKDF are in Web Crypto. ChaCha20-Poly1305 and
  HPKE (RFC 9180) need a library. Raw DEFLATE is `CompressionStream("deflate-raw")`.

## Test vectors

[`vectors/`](vectors/) holds the worked examples as JSON. Piru's test suite reads the same
files, so a value there is one the app computes or accepts.

| File | Covers |
|---|---|
| `relay-auth-v2-vector.json` | request signing and the relay's name |
| `sync-interop-vectors.json` | two sealed envelopes, the batches inside them, their signatures |
| `join-vectors.json` | join codes, slot ids, commits, the transcript hash, check words |
| `protocol-doc-vectors.json` | id derivations, a membership record and what it resolves to, links statements, pairing links and mailboxes, a sealed hello |

## When this and Piru disagree

Piru is the reference. If a client built from these pages and Piru disagree about a byte,
that is an error in the pages: please open an issue on this repository.

## License

The text in this folder is licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The files in `vectors/` are
dedicated to the public domain under
[CC0 1.0](https://creativecommons.org/publicdomain/zero/1.0/).

Anyone may implement this protocol, in any program, under any license. Piru and piru-relay
are GPL-3.0; a client written from these pages is not a derivative of either.
