# 4. People and pairing

A person's sharing identity, the invite link two people exchange, the envelope they seal to
each other, and the relay mailboxes that carry it. With this part a client can show an invite
that Piru accepts, take one of Piru's, and exchange messages with a Piru device.

## A person's sharing identity

| Field | Form |
|---|---|
| Person id | a random UUID (version 4), never all zero. It stays when the key is rotated |
| Pairing key | an X25519 key pair. The private key stays on the person's own devices |
| Name | a name as part 1 defines one |
| Avatar | a monogram of one or two upper-case letters or digits, or one emoji; optionally a photo |

A sharing identity is separate from a device's keys, and no membership record holds a pairing
key. The person id is also not the owner id inside the person's membership record: the two
are different UUIDs. A device that loses the private key makes a new identity and pairs again.

### The check code

Two paired people can compare twelve groups of five digits to see that each holds the other's
real key. For one identity with public key `K` and person id `P`:

```
h = 0x00 0x00 ‖ K ‖ P (16 bytes)
repeat 5,200 times:  h = SHA-512(h ‖ K)
group g (0…5) = the 5 bytes h[5g … 5g+4] as an integer, modulo 100,000, as 5 digits
```

The code is the six groups of one identity, then the six of the other. The identity whose
thirty digits sort first comes first.

## The invite link

A pairing code carries one person's identity to another, as a link or a QR code of a link.

| Form | Fields are in |
|---|---|
| `https://kagerou.glass/piru/pair#<fields>` | the fragment, which a browser does not send to the server |
| `https://piruapp.com/pair#<fields>` | the fragment |
| `piru://pair?<fields>` | the query. Piru writes this form in its QR codes |

Piru opens only these three, and any client may write them. `<fields>` is `key=value` pairs
joined by `&`, in any order:

| Key | Holds | Required |
|---|---|---|
| `v` | the text `1` | yes |
| `id` | the person id | yes |
| `k` | the public pairing key, base64url | yes |
| `n` | the name | yes |
| `e` or `m` | an emoji avatar, or a monogram | no |
| `h` | the person's hello mailbox id (below) | no |
| `r` | the server mark (below) | absent on Piru's relay |
| `p` | the person the code is shown to | no |

- Values are percent-encoded UTF-8. A space is `%20`; `+` is a plus sign. `&`, `=`, `#` and
  `%` inside a value must be encoded.
- A reader ignores keys it does not know.
- A code carries no signature and no expiry. It is as trustworthy as the way it arrived.

```
https://kagerou.glass/piru/pair#v=1&id=aaaaaaaa-0000-4000-8000-00000000000a&k=eaYx7t4b-cmPEgMs3q3Q56B5OY_HhriMyEbsia-FpRo&n=Sam&m=S&h=4rPYWWA04kW-H9riUiukH3QybKm37Fgr1fEmUkRdMnM
```

**Taking a code** is local: the device files the person under the id, key, name and avatar.
It refuses its own code and a code from another relay. When the person is already filed under
another key, it replaces the key only when its user confirms.

### The server mark

Two people must use the same relay to reach each other. A person on a relay other than
`relay.kagerou.glass` writes

```
r = base64url(SHA-256("glass.kagerou.piru.pair.server.v1\n" ‖ relay name)[0..8])
```

For `relay.example.org` that is `r=wGWDtm59Rxo`. A reader computes its own relay's mark the
same way and refuses a code whose mark differs.

## The share envelope

Everything one person sends another is sealed in a share envelope:

```json
{
  "format": "piru-share",
  "version": 2,
  "sender": { "id": "<UUID>", "key": "<base64, 32 bytes>" },
  "recipients": [ { "id": "<UUID>", "enc": "<base64, 32 bytes>", "sealedKey": "<base64, 48 bytes>" } ],
  "body": "<base64: nonce (12) ‖ ciphertext ‖ tag (16)>"
}
```

This is plain JSON. `sender` and `recipients[].id` are person ids, and `sender.key` is the
sender's public pairing key.

1. `header = "piru-share|2|" ‖ the sender's person id as lower-case UUID text ‖ "|" ‖ the
   sender's public key (32 bytes)`.
2. The plaintext is compressed with raw DEFLATE.
3. `body` is the compressed bytes under ChaCha20-Poly1305 with a random 32-byte content key
   and `header` as associated data.
4. For each recipient the content key is sealed with HPKE in the suite of part 1 (mode
   `auth`, X25519, HKDF-SHA256, ChaCha20-Poly1305): `skS` the sender's private pairing key,
   `pkR` the recipient's public pairing key, `info` = `"piru-share/1"`, and associated data
   `header ‖ SHA-256(body)`.

A reader refuses an envelope over 4,000,000 bytes, a `version` above 2, and one that inflates
past 8,000,000 bytes. Opening proves only that the key the envelope names sealed it, so the
reader then checks that `sender.id` and `sender.key` are the ones it expects.

## The link mailbox

Two paired people share two relay mailboxes that no one else can name, one per direction. For
messages to person `R`:

```
shared  = X25519(own private pairing key, the other person's public pairing key)
seed    = HKDF-SHA256(ikm = shared, salt = empty,
                      info = "glass.kagerou.piru.sync.link.mailbox.v1\n" ‖ R's person id (16 bytes) ‖ server)
key     = the Ed25519 key pair with private seed `seed`
mailbox = base64url(SHA-256(Ed25519 public key))
```

`server` is empty on `relay.kagerou.glass` and `"\n" ‖ relay name` on any other relay.

- A person **reads** the mailbox derived with their own id, signing those relay requests with
  the derived key.
- A person **writes** to the mailbox derived with the other's id, with an ordinary
  `POST /v1/send` signed by the sending device's own key.
- A client reads its inbound mailbox once as soon as it files a person, which creates it
  (part 1).

A message in a link mailbox or a hello mailbox is one relay blob:

| Offset | Size | Content |
|---|---|---|
| 0 | 8 | ASCII `PIRULINK` |
| 8 | 4 | `n`, the envelope's length |
| 12 | `n` | a share envelope as JSON |
| 12 + `n` | to the end | zero bytes, up to the smallest relay blob size |

The envelope is sealed to the one other person, and its plaintext is

```json
{ "purpose": "glass.kagerou.piru.sync.link.v1", "message": { "<kind>": { "_0": { … } } } }
```

| Kind | From | Holds |
|---|---|---|
| `hello` | a person who took an invite, to the hello mailbox | their card, without a photo |
| `card` | each person, to the people they paired with | `{"name","avatarKind","avatarText","photo"}` |
| `holds` | a person who took a key rotation | `{"key"}`: the other's new public key that they now hold |
| `invite`, `accept` | an owner and a reader | part 5 |

`avatarKind` is `monogram` or `emoji`. `photo` is optional base64 of an image file of at most
65,536 bytes and 2,048 pixels a side; a client sends a square JPEG or PNG of at most 256.

A card may also carry `"heard"`: base64 of the SHA-256 of the recipient's own card as the
sender holds it, computed over that card's content with `heard` left out, or empty when it
holds none. A sender whose recipient's cards carry `heard` sends its card again, at most
three times and twenty hours apart, until the recipient's `heard` names it. A recipient that
never sends `heard` gets each card once. A reader ignores `heard` when it does not use it.

A reader accepts a blob in a link mailbox only when the envelope's `sender.id` and
`sender.key` are those of the person filed there, it opens, and `purpose` is exactly that
text. Everything else is acknowledged and dropped. A message can arrive more than once.

## The hello mailbox

Taking a person's invite tells that person nothing. The hello mailbox closes the gap, so that
one invite is enough to pair. Each identity has one, which only its holder reads:

```
seed    = HKDF-SHA256(ikm = own private pairing key, salt = empty,
                      info = "glass.kagerou.piru.sync.hello.mailbox.v1\n" ‖ own person id (16 bytes) ‖ server)
mailbox = base64url(SHA-256(the Ed25519 public key of `seed`))
```

Its id is the invite's `h`. The person who shows the invite reads the mailbox first, which
creates it.

- **Saying hello.** A device that files a person from a code with `h` sends a `hello` with its
  own name and avatar, sealed from its identity to the inviter's id and key, to the mailbox
  `h`.
- **Reading.** The reader acknowledges every item, since anyone holding the invite can write
  there. A hello from an id it has not filed is kept as an introduction, and the person is
  filed only on the owner's yes. A hello never replaces a filed person's key.
- After a hello in either direction, each side sends the other its `card` through the link
  mailbox.

An invite without `h` pairs one way, and each side must take the other's code.

## Pairing key rotation

An owner replaces a pairing key when a device that held its private half is removed from the
owner's journal. The person id stays and an **epoch** rises by one. A client need not rotate
its own key, but one linked with a Piru owner must take that owner's rotations, or it loses
the link mailbox with them 30 days later.

The rotating device signs, under `glass.kagerou.piru.sync.pairing-rotation.v1`:

```
person id (16) ‖ the owner's journal id (16) ‖ epoch (u64) ‖ the new public pairing key (32)
```

and sends each linked person's devices a control payload:

```json
{ "rotation": { "_0": {
    "rotation": { "identity": "<person id>", "journal": "<UUID>", "epoch": 1, "key": "<base64>", "device": "<signer>", "signature": "<base64>" },
    "record": { …the owner's membership record… } } } }
```

A device takes it when:

- it follows that journal's membership, `record.journal` is `rotation.journal`, and
  `identity` is the person it is linked with for that journal;
- `epoch` is at least 1 and `key` is 32 bytes;
- the sender and `rotation.device` are both active devices of the journal's owner in the
  record, and the signature verifies under `rotation.device`'s signing key.

A higher epoch replaces a lower one. At equal epochs the key whose bytes sort later wins, and
a held rotation whose signer has been removed gives way to any valid one. The device then files the person under the new key, deletes the
inbound link mailbox derived from the old key, and sends a `holds` carrying the new key to
the link mailbox derived from it.

The owner's devices keep reading the old key's mailbox for 30 days, or until the person shows
they hold the new one.

## Among one owner's devices

Two control payloads, sealed only between devices of one owner, let all of them serve a
pairing that one of them made:

```json
{ "pairings": { "_0": [ { "person": "<UUID>", "name": "…", "key": "<base64>", "identity": "<UUID>", "privateKey": "<base64>" } ] } }
{ "acknowledged": { "_0": [ { "person": "<UUID>", "key": "<base64>" } ] } }
```

`pairings` lists each paired person with the identity the owner is paired as, private key
included. `acknowledged` lists who has shown they hold which of the owner's keys. A client
with one device per person sends and receives neither.

## Test vectors

`protocol-doc-vectors.json` holds two people's keys with their link and hello mailboxes on
`relay.kagerou.glass` and on `relay.example.org`, invite links, a sealed hello to open, and a
check code.
