# 2. The membership record

A journal's membership record says which devices belong to the journal's owner. It is a set of
signed statements that only grows. Devices send each other the whole record, merge by set
union, and compute the members from the statements alone, so every device that holds the same
statements gets the same answer.

The record holds the owner's own devices. The people a journal is shared with, and their
devices, are in the links record (part 5).

## Statements

A statement is one signed fact, written as canonical JSON (part 1). Statements name each other
by id.

```
id        = base64url(SHA-256(payload))                                      43 characters
signature = Ed25519 over "glass.kagerou.piru.sync.membership.v1\n" ‖ payload
```

| Field | Type | Meaning |
|---|---|---|
| `kind` | string | `found`, `admit`, `remove`, `rekey` or `present` |
| `journal` | UUID | the journal |
| `device` | UUID | the device the statement is about |
| `signer` | UUID | the device that signed, or the id of the admission key that signed |
| `at` | integer | the signer's clock in milliseconds since 1970. Shown to people; no rule orders by it |
| `seen` | array of ids | the newest statements the signer held when it signed |
| `person` | UUID | the journal's owner |
| `signingKey`, `agreementKey` | base64, 32 bytes | the admitted device's Ed25519 and X25519 public keys |
| `name`, `platform` | string | the device's name, and `iOS`, `macOS`, `Android` or `Web` |
| `admissionKey`, `admissionAgreementKey` | base64, 32 bytes | an admission key's Ed25519 and X25519 public keys |
| `links` | array of ids | on a removal: the removed device's shares and stops that still count (part 5) |

Every statement carries the first six. Of the others, each kind carries only its own:

| Kind | Also carries | Signed by | Says |
|---|---|---|---|
| `found` | `person`, both keys, `name`, `platform`, optionally an admission key | the first device, with `signer` = `device` and `seen` = `[]` | founds the journal, names the owner, admits the first device |
| `admit` | `person` (the same as in `found`), both keys, `name`, `platform` | an active device, or a current admission key | admits `device` under those keys |
| `remove` | optionally `links` | an active device other than `device` | removes `device` for good, and retires the admission keys named in its past |
| `rekey` | an admission key | an active device, with `signer` = `device` | names one more admission key |
| `present` | nothing | a device, with `signer` = `device` | changes nothing. It shows the device holds the key it was admitted with |

A statement that sets another kind's field is refused.

```json
{"agreementKey":"D6poTtKIZ7l/Smot7l34zpdOdrcBjj8iocTPJnhXDyA=","at":1700000000000,"device":"9A14E977-E0F8-4CEE-8EC9-EDF8A39D7560","journal":"1C0FFEE0-0000-4000-8000-0000000000AA","kind":"found","name":"Browser","person":"0B0E0000-0000-4000-8000-0000000000BB","platform":"Web","seen":[],"signer":"9A14E977-E0F8-4CEE-8EC9-EDF8A39D7560","signingKey":"0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="}
```

That statement's id is `8z2JLw13_altL4XoVzMhxo6z7zttXjNHWwNZZs3HzoI`.

| Limit | Value |
|---|---|
| `name` | 64 bytes of UTF-8 |
| `platform` | 32 bytes of UTF-8 |
| `seen`, `links` | 64 ids each, an id at most 64 bytes |
| Payload, not counting the ids in `seen` and `links` | 2,048 bytes |
| All statements of a record, payloads and signatures | 524,288 bytes |

### `seen`

`seen` lists the ids of the verified statements the signer held that no other verified
statement it held had seen: one id when it knew a single line of history, one per branch otherwise. A statement's
**past** is those statements and everything they saw. Two statements are concurrent when
neither is in the other's past.

Only the founding statement has an empty `seen`. A statement counts only once every statement
in its past is held.

### Admission keys

An admission key is a key pair of the journal, separate from every device, that may sign
`admit` statements. Piru keeps its private half in the owner's iCloud Keychain so that the
owner's Apple devices join with no code. Its id is a version 8 UUID, which tells it from a
device id (version 4):

```
admission key id = SHA-256("glass.kagerou.piru.sync.admission.v1\n" ‖ Ed25519 public key)[0..16]
                   with byte 6 = (byte 6 & 0x0F) | 0x80 and byte 8 = (byte 8 & 0x3F) | 0x80
```

A client that never holds an admission key leaves both fields out of its `found` and never
signs a `rekey`. It still meets both in the records of Piru journals.

## The anchor

The **anchor** is the id of the journal's `found` statement. A reader trusts a record through
its anchor, which it learned outside the record: by founding the journal, from the welcome
when it joined, or from the invite or accept that carried another person's record. A record
that arrives with another anchor for a journal already held is ignored whole.

A record resolves only when it holds its anchor statement, and that statement is a `found` for
the record's journal whose signature verifies under its own `signingKey`.

## The record as it travels

```json
{
  "journal": "1C0FFEE0-0000-4000-8000-0000000000AA",
  "anchor": "8z2JLw13_altL4XoVzMhxo6z7zttXjNHWwNZZs3HzoI",
  "statements": [ { "payload": "<base64>", "signature": "<base64, 64 bytes>" } ]
}
```

This is plain JSON. A sender includes every statement it holds, ordered by id. A receiver
accepts any order, drops a statement that is not canonical or breaks a limit, and refuses the
whole record when it does not parse or exceeds 524,288 bytes.

In a sealed envelope the record is the content of a `membership` payload:
`{"membership":{"_0":{"journal":…,"anchor":…,"statements":[…]}}}`.

## Resolving

Resolution reads the statements and answers: the owner, every device ever admitted with its
keys, which of them are removed, and the current admission keys. It depends on the statements
alone, never on arrival order or a clock.

1. **Grounding.** A statement takes part only when every id in its `seen` is held and takes
   part too, down to the anchor.
2. **Verified.** A statement is verified when everything in its past is, its signer was
   admitted in the state its past builds, and its signature verifies under the key the signer
   was admitted with there. The state a past builds is rules 3 to 7 applied to the
   statements of that past alone, never to the whole record.
3. **Admission.** A verified `admit` counts when its signer is active in that state and the
   state has never admitted the device id.
4. **Removal.** A verified `remove` counts when its signer is active in that state, the state
   has admitted the target, and the target is not the signer. Any device can be removed, the
   founder included.
5. **Standing.** A statement stands when an admission of its signer stands in its past and no
   standing removal of its signer was made without seeing it. So what a removed device signed
   stands only if every removal of it had seen it.
6. **Admission keys.** The current keys are the ones the anchor and standing `rekey`
   statements name. A standing removal retires every key named in its past, and with it the
   admissions that key signed which the removal had not seen.
7. **Conflicts.** Removals that defeat each other all stand: when A removes B and B removes A,
   neither having seen the other, both are removed.

A removed device id never becomes active again. A device id that two standing admissions name
with different keys ends removed.

A device is a **prover** once the record verified anything it signed. A device that was
admitted by another and has signed nothing signs a `present` before it answers an invite
(part 5).

Piru is the reference for the cases these rules leave to an implementation, such as conflicts
that run through three or more devices or through an admission key:
`Piru/Data/Sync/SyncMembershipRecord.swift` in the Piru repository, with
`PiruTests/SyncMembershipAdversaryTests.swift` beside it.

## Signing a new statement

- `seen` holds at most 64 ids. A signer with more branches than that keeps the ones its
  statement needs, then its own.
- A statement must have in its past the signer's own admission. A `remove` or `rekey` must
  also have the statement that introduced each current admission key, and a `remove` the
  target's admission.
- A removal retires every admission key, so joining without a code is paused until an active
  device signs a `rekey`.

## Exchange

- A device sends its journal's record, whole, to every other active device of the journal and
  to the devices of the people the journal is shared with, whenever it holds something that
  device has not been sent. A device that merges something new forwards the record.
- A merge takes effect at once: nothing more is sealed to a device the record now shows
  removed, and nothing more is taken from it.
- The device that signs a removal sends the removed device, once, a `membership` payload
  holding only that removal and its past, so it can see that it is out and who removed it.
- A device that finds itself removed turns sync off and keeps its entries.

## A single-device client

A client with one device that founds its own journal needs this of its own record:

1. **Found the journal**: one `found` statement with a new random `journal`, a new random
   UUID for the owner as `person` (not the pairing person id of part 4), the device's id as
   `device` and `signer`, its two keys, its name and platform, and no admission key.
2. **Keep the record and its anchor**, and send the record where the protocol asks for it: an
   accept carries it, and the devices of an owner who shares with it are sent it (part 5).
3. **Merge what arrives** for its own journal and anchor.

The founder is a prover by its founding statement and signs nothing more.

To read another journal's record, such as one shared with it, a client resolves it by the rules above,
with every kind.

## Accepted limits

- Any active device can admit a device and can remove any other.
- There is no trusted clock. A removed device can sign statements with a `seen` from before
  its removal. Nearly all of them fall, but a backdated removal of the device that removed it
  puts both out. The remover then joins again with a code from a device still in.
- A removed device still signed into the owner's Apple Account can join again once an
  admission key is current. The pause after a removal is there so the owner signs that device
  out first.
- The pause is skipped when the removed device named its platform as Android, since such a
  device never held the account's key. A modified client signed into the owner's Apple
  Account that names itself Android can therefore join again after its removal.

## Test vectors

`protocol-doc-vectors.json` holds a four-statement record (`found`, `admit`, `present`,
`remove`) with its keys, each payload, id and signature, and what the record resolves to as
each statement is added.
