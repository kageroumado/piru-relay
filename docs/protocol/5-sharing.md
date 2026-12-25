# 5. Linked people

A person shares their journal with a person they are paired with. The person whose journal it
is is the **owner**; the other is the **reader**. A reader's devices receive the owner's
entries and write entries of their own into the owner's journal.

- "The reader's person id" is the id the two paired under (part 4).
- Every device, on either side, has a journal of its own with a membership record of its own.
  A client that only reads someone else's journal still founds one first (part 2): the accept
  it sends carries that record.

## The two records of a journal

| Record | Signed by | Says |
|---|---|---|
| Membership record (part 2) | the owner's devices | which devices are the owner's |
| Links record | the owner's devices | which people the journal is shared with, in what scope, and which devices each of them has |

A reader's devices sign nothing into the owner's records. One of the owner's devices, the
reader's **steward**, copies the reader's devices into the links record from the reader's own
membership record, which it follows.

An owner device holds the whole links record. A reader's device holds its **part**: while the
journal is shared with the reader, the statements about every person it is shared with now
and the stops of everyone it is no longer shared with; once sharing stops, the statements
about that reader alone.

## Links statements

A links statement has the form of a membership statement (part 2): canonical JSON, the id
`base64url(SHA-256(payload))`, travelling as `{"payload","signature"}`. It is signed under
`glass.kagerou.piru.sync.links.v1`, and its `seen` is always `[]`.

| Key | Type | In | Meaning |
|---|---|---|---|
| `kind` | string | all | `share`, `stop`, `admit` or `remove` |
| `journal` | UUID | all | the owner's journal |
| `person` | UUID | all | the reader's person id |
| `signer` | UUID | all | the owner device that signs |
| `device` | UUID | all | `share`, `stop`: the signer. `admit`, `remove`: the reader's device |
| `at` | integer | all | the signer's clock, milliseconds since 1970 |
| `seen` | array | all | `[]` |
| `prior` | id | all, optional | the signer's previous statement about this person |
| `epoch` | integer, 1 … 2^40 | `share`, `stop` | orders shares and stops about one person |
| `scope` | string | `share` | `everything` or `sessions` |
| `follows` | id | `share`, optional | the anchor of the reader's own membership record |
| `under` | id | `admit`, `remove` | the share the statement is made under |
| `signingKey`, `agreementKey` | base64, 32 bytes | `admit` | the reader device's public keys |
| `name`, `platform` | string | `admit`, optional | the reader device's name and platform, without `"`, `\` or control characters. The steward strips those and cuts to the limits below |

```json
{"at":1800000000000,"device":"101E958C-5564-4790-9D4E-FF875216E5F6","epoch":1,"journal":"11111111-2222-4333-8444-555555555555","kind":"share","person":"66666666-7777-4888-8999-AAAAAAAAAAAA","scope":"everything","seen":[],"signer":"101E958C-5564-4790-9D4E-FF875216E5F6"}
```

That statement's id is `ge40yhK8CqB8JW8YvqAZ2jfHWXeCqQD7xZJXsQ5_ayM`.

- A statement with a key of another kind is dropped.
- An `admit` is dropped unless `device` is the device id its `signingKey` gives (part 1).
- **`prior`** chains the statements one device signs about one person: each names the one
  before it.
- **`share`**: `epoch` is one more than the higher of the person's current epoch and their
  tombstone (below). `follows` is set when the share is signed on taking an accept.
- **`stop`**: `epoch` is the person's current epoch plus one.
- **`admit` and `remove`** are signed by the steward only, with `under` the share in force.
  One whose `prior` is neither that share nor a counting statement about the person is not
  read.

| Limit | Value |
|---|---|
| Statement payload | 2,048 bytes |
| `name`, `platform` | 64 and 32 bytes of UTF-8 |
| People shared with at once | 8 |
| Active devices per person | 16 |
| Admissions under one share | 32 |
| Record | 524,288 bytes of payloads and signatures |

### The record as it travels

```json
{
  "journal": "11111111-2222-4333-8444-555555555555",
  "statements": { "<statement id>": { "payload": "<base64>", "signature": "<base64>" } },
  "tombstones": { "<person id>": 7 }
}
```

This is plain JSON. A **tombstone** is an unsigned epoch for a person the record no longer
keeps: shares about them at or below it count for nothing. Only owner devices exchange
tombstones; a reader's device takes none. Merging is the union of statements.

## Resolving the links record

Resolution reads a links record against the resolved membership record of the same journal.

1. **Which statements count.** The signer must be a device of the owner in the membership
   record, and the signature must verify under its signing key. All statements of an active
   signer count. Of a removed signer, only the shares and stops that every removal of it names
   in `links`.
2. **Shared or stopped.** For one person, take the counting stops and the counting shares
   above the person's tombstone. Order them by higher `epoch`, then a `stop` before a
   `share`, then the smaller id. Keep each signer's first, and of those the first 4. If the
   first is a `stop` the person is stopped. Otherwise the journal is shared with them, with
   scope `sessions` if any kept share at the first one's epoch says so and `everything` if
   none does.
3. **The share in force** is the person's counting share with the highest epoch, the smallest
   id among equals. Its signer is the **steward**, and its `follows` is the **anchor
   followed**.
4. **The person's devices** come from the steward's `admit` and `remove` statements whose
   `under` is the share in force, read along their `prior` chain from that share. A device is
   active when on every branch of the chain its last statement is an `admit`, every `admit`
   of it names the same keys, and the person is not stopped.
5. A device id in the owner's membership record is never a reader's device. A device id active
   under two people is active under neither.
6. At most 8 people are shared with: the first 8 by the id of their share in force.

A new `share` at a higher epoch moves the steward to its signer. The person then has no
devices until that steward takes an accept and admits them again.

Piru is the reference for the caps and tie-breaks: `Piru/Data/Sync/Linked/SyncLinksRecord.swift`.

## The invite and the accept

Both are link messages (part 4), sealed between the two people's pairing keys.

```json
{"invite":{"_0":{
  "id": "<random UUID>",
  "journal": "<the owner's journal>",
  "record": { …the owner's membership record… },
  "links": { …the reader's part… },
  "share": "<id of the share in force for this reader>",
  "scope": "everything"
}}}
```

An owner device sends an invite when it signs a share, and again every 20 hours while it is
unanswered.

A reader's device takes an invite when `record` resolves and `links`, resolved against it,
shows the journal shared with the reader's person id. It stores the link (the journal, the
owner's person id, name and pairing key), the record and the part. It then answers every
invite for that journal, the first and each repeat, with an accept:

```json
{"accept":{"_0":{
  "invite": "<the invite's id>",
  "journal": "<the owner's journal>",
  "share": "<the invite's share>",
  "record": { …the reader's own membership record… },
  "device": "<the answering device's id>",
  "signature": "<base64, 64 bytes>"
}}}
```

The signature is by that device's signing key over

```
"glass.kagerou.piru.sync.accept.v1\n" ‖ invite (16 bytes) ‖ journal (16 bytes)
  ‖ share (UTF-8) ‖ 0x0A ‖ the anchor of `record` (UTF-8)
```

An accept is valid when `record` resolves, `device` is an active device of that record's
owner, and the signature verifies under the key the record gives it.

An owner device that opens a valid accept:

| When | It |
|---|---|
| the journal is not shared with the reader now, or `share` is not their share in force | drops it |
| `share` is in force and the accept answers this device's pending invite | stores `record` as the reader's **followed record**, signs a new `share` with `follows` set to that record's anchor (which makes it the steward), and admits the reader's devices |
| `share` is in force but the invite was another owner device's | leaves it unacknowledged for that device |

## The steward follows the reader's record

The steward lists exactly the devices the reader's own membership record says. It admits each
active device of the followed record that:

- has the id its signing key gives;
- is a prover in that record (part 2), which is what a `present` statement is for;
- does not appear in the owner's membership record or under another person.

It signs a `remove` for an admitted device that no longer qualifies. Each time the reader adds
or removes a device, the reader's devices send their changed record to the owner's devices,
and the steward follows.

## What is sent to whom

Everything here is a control payload in a sealed envelope (part 1).

| Sender | Payload | To | When |
|---|---|---|---|
| owner device | `membership`: the journal's record | the owner's other devices and every reader's active devices | it changed |
| owner device | `links`: the whole record | the owner's other devices | it or the membership record changed |
| owner device | `links`: a reader's part | that reader's devices | it or the membership record changed |
| owner device | `membership`: a followed record | the owner's other devices | it changed |
| reader's device | `membership`: its own journal's record | the owner's active devices | it changed |
| reader's device | `linked` | its own person's other devices | once per shared journal |
| reader's device | `leave` | the owner's devices | on leaving |

- A reader's device takes a `links` payload only from an active device of the owner in the
  owner's membership record it holds.
- A `linked` notice lets a reader's other devices read the shared journal too. A client with
  one device per person sends none and receives none.

The notice is `{"linked":{"_0":{"device","payload","signature"}}}`, and its payload is

```json
{
  "journal": "<the telling device's own journal>",
  "link": { "journal": "<the shared journal>", "me": "<the reader's person id>", "sharer": "<the owner's person id>", "sharerKey": "<base64, the owner's pairing key>", "sharerName": "…" },
  "links": { …the reader's part… },
  "record": { …the owner's membership record… }
}
```

It is signed under `glass.kagerou.piru.sync.linked.v1` over the payload bytes as they travel,
which need not be canonical: Piru writes sorted keys with `/` escaped as `\/`. A device takes
a notice when `device` is an active device of its own journal's owner, the signature
verifies, and `journal` is its own journal. It then handles `link`, `record` and `links` as
an invite's, with `link.me` as the reader's person id, and sends no accept.

## What the engine merges under

The membership of part 3, for a shared journal:

- **Devices:** the owner's devices, and every device the links record lists for a person. A
  device is retired when the membership record shows it removed or the links record does not
  show it active.
- **Writers:** every person in the resolved links record, shared or stopped.
- **Readers:** each person the journal is shared with now, with their scope.

A reader's device builds the same from the owner's membership record and its part. It sends
nothing for the journal while it is not active there.

## Stopping and leaving

- **Stopping.** Any active owner device signs a `stop`. The reader's devices receive it in
  their part. A reader's device whose part shows its person stopped stops reading and
  writing, keeps the records bound to its own person, and deletes the rest of its copy.
  Sharing again is a new `share` at a higher epoch and a new invite.
- **Leaving.** A reader's device deletes its copy and sends each owner device
  `{"leave":{"_0":{"journal":"<the owner's journal>","person":"<the reader's person id>"}}}`.
  An owner device that takes it from an active device of that person signs a `stop`.
- A reader's device that the links record no longer shows active keeps its link and waits. It
  is active again when a part lists it.

## Walk-throughs

O is the owner with journal `Jo`. R is the reader with own journal `Jr`. Both are paired.

### A client reads a Piru owner's journal

1. O's device signs a `share` and posts an `invite` to the link mailbox R reads.
2. R reads that mailbox, opens the invite, checks it and stores the link, `Jo`'s record and
   its part.
3. R posts an `accept` carrying `Jr`'s record to the link mailbox O reads, and acknowledges
   the invite.
4. O's device takes the accept, signs a second `share` with `follows`, and an `admit` for R's
   device.
5. O's device sends R's device mailbox `membership` (`Jo`'s record) and `links` (R's part).
6. R reads its device mailbox and merges both. Its part now lists its own device as active.
7. R sends each of O's devices a catch-up `summary` for `Jo` (part 3) and merges the answers.
   When the first catch-up has finished, R may send its own batches.
8. From step 4 on, O's devices seal their batches, narrowed to R's scope, to R's device.

Afterwards R keeps reading both mailboxes, answers every further invite for `Jo`, merges every
`membership` and `links` payload for `Jo`, acts on a stop, and sends `Jr`'s record to O's
devices whenever it changes.

### A client shares its journal with a Piru reader

1. The client signs a `share` for R (epoch 1, no `follows`) and posts an `invite` with `Jo`'s
   record and R's part, which is that one share.
2. R's Piru device stores the link and posts an `accept` carrying `Jr`'s record.
3. The client reads the link mailbox, checks the accept, and stores `Jr`'s record as the
   followed record. It signs a second `share` (epoch 2, `follows` = `Jr`'s anchor, `prior` =
   the first share) and an `admit` for each qualifying device of `Jr`.
4. The client sends those devices `membership` (`Jo`'s record) and `links` (R's part).
5. R's devices find themselves active and each sends a catch-up `summary`. The client answers
   with what R may read (part 3). That is the reader's first data.
6. From then on the client seals each batch, narrowed to R's scope, to R's active devices,
   and merges the batches R's devices send.

Afterwards the client reads the link mailbox for accepts, follows `Jr`'s record as it
changes, sends `Jo`'s record and R's part again when either changes, and signs a `stop` on a
`leave`.

Before step 3, R's devices already send the client their record in envelopes it cannot open,
because it does not accept envelopes from them yet. It leaves those unacknowledged (part 1).

## Accepted limits

- Someone holding a reader's device reads what the reader reads until the reader removes
  that device in their own journal.
- Someone holding an owner device signs anything an owner device can until it is removed.
  After that only the shares and stops its removal names still count.
- Readers see each other's entries through catch-up only, never live.
- A `stop` signed while the person's steward is removed may not reach every device of theirs.
  Nothing more is sealed to them either way.

## Test vectors

`protocol-doc-vectors.json` holds a chain of five links statements (two shares, an admit, a
remove, a stop) with their ids.
