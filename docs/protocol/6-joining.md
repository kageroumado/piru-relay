# 6. Joining a device with a code

A device joins a journal through a short exchange with a device that is already a member. The
member is the **old device**, the other the **new device**. The old device shows a code. The
two meet in a join slot on the relay that the code names, exchange four messages, both people
confirm, and the old device admits the new one and sends it a welcome.

This part matters only to a client that becomes one of a journal's own devices. Sharing
between people (parts 4 and 5) does not use it.

The code only finds the slot. What authenticates the exchange is three check words that both
people compare, or, when the new device scanned a QR code, a secret the QR code carries and
the relay never sees.

## The code and the link

A code is a number from 0 to 99 and three words of the BIP-39 English word list, 11 bits
each: `4 orange tiger lemon`. Typed input is lower-cased and split at whitespace, `-`, `_`,
`,` and `.`.

```
slot = base64url(SHA-256("glass.kagerou.piru.sync.join.slot.v1\n" ‖ "4 orange tiger lemon"))
```

Anyone who sees a slot id can find the code by search, and nothing rests on the code being
secret.

The QR code holds a link:

```
piru://sync-join?code=4%20orange%20tiger%20lemon&relay=relay.example.org:8443#k=AQgPFh0kKzI5QEdOVVxjag
```

- `code` is percent-encoded, with `%20` for each space.
- `relay` is the old device's relay name (part 1), a host name and never an IP address,
  present only when it is not `relay.kagerou.glass`. A reader never dials it. It compares the name with the relay it uses
  and stops when they differ.
- The fragment `k` is a random 16-byte secret in base64url. It is never sent anywhere.

A client records honestly whether its own camera read the code from the other device's
screen or the link arrived another way. Only the first may skip a confirmation.

## What each side sends about itself

```
party    = lp(device id, 16 bytes) ‖ lp(signing key) ‖ lp(agreement key) ‖ lp(name) ‖ lp(platform)

holdings = lp(owner name) ‖ lp(u64(entries)) ‖ lp(u64(sessions)) ‖ lp(u64(medications))
           ‖ lp(hasRecords, 1 byte) [ ‖ lp(sharing) ]
sharing  = lp(person id, 16 bytes) ‖ lp(public key) ‖ lp(name) ‖ lp(avatar) ‖ lp(emoji, 1 byte)
```

- A **party** is a device: its id, two public keys, a name (part 1) and a platform of at most
  32 characters. An offer or reveal whose party has an invalid key, or a name that is empty
  or not already clean, is refused.
- **Holdings** are what a side's journal holds: the owner's name, three counts, whether it
  has any record a join would merge, and optionally the owner's sharing identity (part 4).
  Both people read them before two journals become one.

Each side draws a random 32-byte seed, and the old device a 32-byte `oldNonce`.

```
nonce          = SHA-256("glass.kagerou.piru.sync.join.holdings.v1\n"        ‖ lp(new seed) ‖ holdings(new))
holdingsCommit = SHA-256("glass.kagerou.piru.sync.join.holdings.commit.v1\n" ‖ lp(old seed) ‖ holdings(old))
commit         = SHA-256(party(new) ‖ lp(nonce))

sealKey(dir)   = HKDF-SHA256(ikm  = X25519(own agreement key, the other's agreement key) [ ‖ secret ],
                             salt = oldNonce ‖ nonce,
                             info = "glass.kagerou.piru.sync.join.holdings.seal.v1\n" ‖ dir)
```

`dir` is `old` or `new`, the side that seals. `secret` is appended only in a scanned join. A
side sends its holdings as a **box**: `nonce (12) ‖ ciphertext ‖ tag (16)` under
ChaCha20-Poly1305 with `sealKey(dir)`, 28 to 1,280 bytes, holding

```json
{"holdings":{"entries":412,"hasRecords":true,"medications":4,"owner":"Ada","sessions":38,"sharing":{"avatar":"A","emoji":false,"name":"Ada","personID":"<UUID>","publicKey":"<base64>"}},"seed":"<base64>"}
```

A box counts as opened only when it has that length, decrypts and parses, `seed` is 32
bytes, `owner` is empty or a clean name, each count is 0 to 100,000,000, `hasRecords` is true
whenever a count is above 0, and a `sharing` has a 32-byte key, a non-empty clean name and an
avatar of at most 64 bytes. `sharing` is left out when there is none.

The JSON may also carry `"confirms":true`, which says the side posts and waits for
`confirmed` (below), and `"pad":"<spaces>"`. A reader ignores `pad` and any key it does not
know. A Piru build that sends `confirms` pads every box to exactly 1,280 bytes, so its
length tells the relay nothing about the name or the counts; earlier builds send boxes of
their natural length. The holdings that `T` and the commits cover are the `lp` form above, which has no
`confirms` or `pad`.

## The slot

The slot is the relay's `/v1/join/{slot}`: two mailboxes, eight messages, ten minutes.

- `POST` with `{"msg":"<base64url of the message>"}`. A device never repeats a post that got
  no answer: the first may have arrived, and a repeat would take the next number.
- `GET ?after=<n>&wait=<seconds>` returns `{"msgs":[{"n","from","msg"}]}`.
- `DELETE` spends the slot. Every failure, cancel and expiry spends it, so a code works once.

Each device takes the messages strictly in order, reads its own posts back, and ends the join
on a gap, a message out of turn, or one from a third mailbox.

## The four messages

Each is plain JSON of one kind, at most 4,096 bytes.

| # | From | Message |
|---|---|---|
| 1 | new | `{"commit":{"_0":"<commit>"}}` |
| 2 | old | `{"offer":{"_0":{party},"journal":"<UUID>","nonce":"<oldNonce>","holdingsCommit":"<base64>"}}` |
| 3 | new | `{"reveal":{"_0":{party},"nonce":"<nonce>","holdings":"<box>","proof":"<guestMAC>"}}` |
| 4 | old | `{"holdings":{"_0":"<box>","proof":"<hostMAC>"}}` |

A party in JSON is `{"device","signingKey","agreementKey","name","platform"}`. `proof` is
present only in a scanned join. Byte strings inside these messages (the commit, nonces,
boxes, proofs and party keys) are padded base64; only the `msg` wrapper is base64url.

- The new device posts its commit before it reads anything, and the old device posts its
  offer only after it has taken the commit. Neither side can then choose the check words.
- Each side checks that the mailbox a party was posted from is
  `base64url(SHA-256(party.signingKey))`.
- The old device checks that the reveal opens the commit, that the box opens, and that the
  holdings and seed in it hash to the revealed `nonce`.
- The new device checks that the box opens and that its contents hash to the offer's
  `holdingsCommit`.

## Check words and the scanned secret

```
T = SHA-256("glass.kagerou.piru.sync.join.sas.v1\n" ‖ party(old) ‖ party(new)
            ‖ lp(journal id, 16 bytes) ‖ lp(oldNonce) ‖ lp(nonce) ‖ lp(holdingsCommit))

bits  = (the first 5 bytes of T as an integer) >> 7
words = list[bits >> 22 & 0x7FF], list[bits >> 11 & 0x7FF], list[bits & 0x7FF]
```

In a typed join each screen shows the three words and the other device's name, and each
person says whether the words match.

In a scanned join the two sides prove the secret instead, and there are no words:

```
scanKey  = HKDF-SHA256(ikm = secret, salt = empty, info = "glass.kagerou.piru.sync.join.scan.v1")
guestMAC = HMAC-SHA256(scanKey, "guest\n" ‖ T)
hostMAC  = HMAC-SHA256(scanKey, "host\n" ‖ T)
```

A scanned join never falls back to the words.

## Confirming

Nothing is admitted or installed until the person at each device has answered: whether the
words match, or in a scanned join whether to add the device, and, when the new device holds
records, whether to merge the two journals.

A new device may go on with no question only when both MACs checked out, its own camera read
the code from the other device's screen, and it holds no record a join would merge.

When both holdings carry `confirms`, the old device admits only after it has read the new
device's yes. After its person's yes the new device posts

```json
{"confirmed":{"_0":"<box>"}}
```

a 60-byte box: ChaCha20-Poly1305 over `T`, under

```
confirmKey = HKDF-SHA256(ikm  = X25519(own agreement key, the other's agreement key) [ ‖ secret ],
                         salt = T,
                         info = "glass.kagerou.piru.sync.join.confirmed.v1\n" ‖ "new")
```

The old device waits for a `confirmed` from the new device's mailbox that opens to `T`,
passing over anything else, and only then signs the admission. Once the new device has
posted it, the join goes on to its end on that side: a post whose answer was lost is looked
for in the slot rather than repeated, and the new device no longer spends the slot on a
cancel. Without `confirms` on both sides, the old device admits on its own person's yes.

When the two journals are two people's, either side can end the join as a share: the owners
pair as people from the sharing identities in their holdings, and no device is admitted. The
two boxes that carry that are `SyncJoinShareSeal` in `Piru/Data/Sync/Join/SyncJoinCode.swift`.

## The welcome

After its person's yes, the old device signs the new device's admission into the membership
record (part 2) and sends the welcome:

```json
{"guest":"<the new device>","host":"<the old device>","journal":"<UUID>","owner":"<the owner's person id>","record":{ …the membership record… },"transcript":"<T>"}
```

This is canonical JSON, with the record's statements ordered by id. It is signed under
`glass.kagerou.piru.sync.join.v1` and sent as the control payload
`{"welcome":{"_0":{"payload":"<base64>","signature":"<base64>"}}}`.

The new device is in no record the old device seals by, so the envelope (part 1) is sealed to
the keys of the exchange: to the new device's agreement key from the reveal, and posted to
the mailbox of its signing key. The new device reads its own inbox for an item from the old
device's mailbox and opens it with the old device's agreement key from the offer.

It accepts the welcome when:

- the signature verifies under the old device's signing key, and the payload is byte for
  byte its own canonical form;
- `transcript` is `T`, and `journal`, `host` and `guest` are the ones of the exchange;
- `record.journal` is `journal`, and `record` resolves with `owner` as its owner, both
  devices active under the keys they exchanged, and the new device admitted by `host`.

The new device then keeps the record as its journal's, turns sync on, and sends nothing of
its own until its first catch-up has run (part 3).

## What the relay learns

The slot id and so the code, both mailboxes, and everything in the offer and the reveal: each
device's id, public keys, name and platform, and the journal's id. The holdings are sealed.
It does not learn the secret, the membership record or anything in a journal.

## Joining by the same Apple Account

Apple devices signed into one Apple Account join with no code, through the journal's
admission key (part 2). Every other client joins with a code.

## Test vectors

`join-vectors.json` pins the word list's hash, codes and their slot ids, and for two
exchanges the party bytes, commit, holdings commit, `T` and the check words.
`sync-interop-vectors.json` pins the two scan MACs under `scan`.
