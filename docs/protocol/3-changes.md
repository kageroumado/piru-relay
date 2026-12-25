# 3. Changes, batches, merge and catch-up

What travels inside a `batch` and a `reconcile` payload, how a receiver merges it, and how two
devices repair what one of them missed.

This part reads a journal's **membership** as parts 2 and 5 resolve it:

| Name | Holds |
|---|---|
| `owner` | the owner's person id |
| `devices` | each device id with its person, its two keys, and whether it is retired: removed, or a linked person's device that is no longer active. A linked person's devices are listed too |
| `writers` | every linked person the journal was ever shared with |
| `readers` | each linked person it is shared with now, with scope `everything` or `sessions` |

## Model

- A **record** is one row of the journal, named by a type and a UUID. Ids are never reused.
- A record is a flat map of **fields**, written independently: two devices that edit different
  fields of one record both keep their edit.
- Every write carries a **reading** of the writer's clock. Readings are totally ordered, and
  for each field the greatest wins on every device.
- A **batch** is the changes one device made in one pass, numbered and signed by it.
- **Catch-up** compares two devices' state by fingerprint and sends the records that differ.

## Readings

```json
{"counter":3,"device":"A99A0000-0000-4000-8000-00000000000A","millis":1800000000000}
```

| Member | Type |
|---|---|
| `millis` | signed 64-bit integer, milliseconds since 1970 |
| `counter` | unsigned integer below 2,147,483,647, orders readings within one `millis` |
| `device` | the device that made the reading |

Readings order by `millis`, then `counter`, then `device` as its 16 bytes.

- **Writing.** With `now` the wall clock: the new reading is (`now`, 0) when `now` is past the
  last reading the device made or took, and otherwise that reading with its counter raised by
  one.
- **Receiving.** A device moves its last reading past every reading it merges, so a write made
  after seeing another always orders after it. A reading more than 3,600,000 ms ahead of the
  receiver's clock is not merged yet: the message is kept and tried later.

## Values

A value is an object with one member:

| Key | Kind | JSON value | Example |
|---|---|---|---|
| `n` | no value | `true` | `{"n":true}` |
| `b` | Boolean | `true` or `false` | `{"b":false}` |
| `i` | signed 64-bit integer | integer | `{"i":-42}` |
| `f` | 64-bit float | its IEEE 754 bit pattern as hex | `{"f":"4055e00000000000"}` (87.5) |
| `s` | string | string | `{"s":"Caffeine"}` |
| `t` | date | seconds since 2001-01-01T00:00:00Z as a float, as hex | `{"t":"41c7d78400200000"}` |
| `u` | UUID | UUID string | `{"u":"11111111-2222-4333-8444-555555555555"}` |
| `d` | bytes | base64 | `{"d":"AAEC/v8="}` |
| `a` | list of strings | array | `{"a":["a/b","日本語",""]}` |

- A hex bit pattern is lower case with no leading zeros: 0.0 is `"0"`, 1.0 is
  `"3ff0000000000000"`. Floats and dates never appear as JSON numbers.
- A date in unix seconds `x` is the float `x − 978307200`.
- A reference to another record is a `u` holding its id, or `n` for none.

**Digest.** A value's 64-bit digest breaks ties between equal readings and feeds the catch-up
fingerprints. It is FNV-1a (offset basis `0xcbf29ce484222325`, prime `0x100000001b3`) over a
tag byte and the value:

| Kind | Bytes |
|---|---|
| no value | `00` |
| Boolean | `01`, then `01` or `00` |
| integer | `02`, then 8 bytes, two's complement |
| float | `03`, then the bit pattern, 8 bytes |
| string | `04`, then `lp(UTF-8)` |
| date | `05`, then the bit pattern, 8 bytes |
| UUID | `06`, then its 16 bytes |
| bytes | `07`, then `lp(bytes)` |
| list of strings | `08`, then the count as 8 bytes, then `lp(UTF-8)` of each |

The digest of the float 5.0 is `0xcdaef30c10712ef6`.

## Changes

| Member | Type | Meaning |
|---|---|---|
| `record` | `{"id": UUID, "type": string}` | the record |
| `fields` | object: field name → `{"stamp": reading, "value": value}` | the fields written, `{}` when none |
| `created` | reading, optional | the record was created at this reading |
| `deleted` | reading, optional | the record was deleted at this reading |

- **A creation** carries `created` and a write for every field of the record type, each with
  an explicit value and the same reading.
- **An edit** carries only the fields that changed, under one new reading.
- **A deletion** is `{"deleted": reading, "fields": {}, "record": …}`.

A change names no person. Its person is the one the membership lists for the device in its
readings.

## Batches

```json
{"changes":[ … ],"device":"A99A0000-0000-4000-8000-00000000000A","journal":"6A0B1C2D-3E4F-4A5B-8C6D-7E8F9A0B1C2D","sequence":7}
```

| Member | Type | Meaning |
|---|---|---|
| `journal` | UUID | the journal |
| `device` | UUID | the sending device |
| `sequence` | integer from 1 | the device's batch number in this journal, never reused |
| `changes` | array | in the order the device made them |

The payload is canonical JSON (part 1), signed under `glass.kagerou.piru.sync.batch.v1`, and
sealed as:

```json
{"batch":{"_0":{"device":"<the sending device>","payload":"<base64>","signature":"<base64>"}}}
```

- The changes of one batch fit 520,192 bytes. A pass with more is split into consecutive
  batches.
- A batch is sent again under the same number until the relay has taken it for every
  recipient.

A receiver drops a batch when the sender is retired, the signature does not verify, the
payload is not canonical, the payload's `device` is not the wrapper's, `sequence` is 0, any
reading names a device other than the signer or has a counter of 2,147,483,647 or more, the
journal is not one it syncs, or it has already taken that sequence number from that sender
for that journal. It keeps a batch whose sender it does not know yet, and tries again when
the membership changes.

Gaps in a sender's numbers are normal. A batch narrowed for another reader may never be sent
to this device, and the relay drops what waits longer than 30 days. Catch-up repairs both.

## Merge

For each record a device keeps a **ledger** entry:

| Part | Meaning |
|---|---|
| `created` | the reading of the creation that stands |
| `author` | the person whose device made it |
| `deleted` | the reading of the owner's deletion |
| `hidden` | the reading of the author's own deletion, when the author is a linked person |
| `fields` | per field, the winning write: its reading and its value's digest |
| `writes` | per person and field, that person's latest write. Kept only while the author is a linked person |
| `deletions` | per person, their earliest deletion. Kept on the same terms |

A record shows in the journal when it has `created` and neither `deleted` nor `hidden`.

- One write **outranks** another when its reading is greater, or the readings are equal and
  its value's digest is greater. Each field keeps the write that outranks the others.
- **An owner's deletion is final.** Nothing later brings the record back, and a client never
  creates a record under an id it has seen deleted.
- **A linked person writes only their own records** (the write rule, below). Their deletion of
  one hides it on every device.
- **On a record a linked person created**, the owner's writes compete with the author's by
  reading, and the owner's deletion is final. Anyone else's writes are refused.
- **An owner's creation of an id beats a linked person's**, whatever the readings. Between two
  creations of the same standing the lesser reading wins.
- A write that arrives before its record's creation waits for it.
- Merging a change twice, or changes in any order, ends in the same ledger.

Applying the ledger to the stored journal:

- Deleting never cascades on the receiver. Records that referred to a deleted record have that
  reference cleared and stay. A device that sends that clearing as an edit stamps it with the
  deletion's `millis` and `counter` and its own device id, never with a new reading.
- A reference whose target has not arrived reads as none until it does.
- A field name, record type or value a device does not understand is kept in its ledger and
  left out of its journal. It is never sent back as changed or deleted.

## Record types

Nineteen types sync between an owner's devices:

`appointment`, `customDrinkPreset`, `customSubstance`, `customUnitPreset`, `dailyDoseItem`,
`diaryPage`, `dose`, `doseRoutine`, `favoriteSubstance`, `inventoryItem`, `labMeasurement`,
`notificationPreferences`, `quickLogDose`, `routineOccurrence`, `session`, `sessionAudience`,
`sessionNote`, `substanceColor`, `userProfile`.

A linked person reads and writes three: `dose`, `session` and `sessionNote`. Their fields
follow. The other sixteen are defined in `Piru/Data/Sync/SyncRecords+Journal.swift` and
`SyncRecords+UserData.swift`, and their content-derived ids in `SyncRecords.swift`.

"Required" means a value other than `{"n":true}`. A creation carries every field of its
table. A float is finite, and a date lies between the years 1 and 4001.

### `dose`

| Field | Value | Meaning |
|---|---|---|
| `substance` | string, required | the substance's name |
| `amount` | float ≥ 0, required | the quantity in `unit`; 0 when `isUnknownDose` |
| `unit` | string, required | `mg`, `g`, `µg`, `mcg`, `ml`, `iu`, or free text such as `tablet` |
| `route` | string, required | `oral`, `sublingual`, `buccal`, `insufflation`, `inhalation`, `intravenous`, `intramuscular`, `subcutaneous`, `transdermal`, `rectal` or `other` |
| `timestamp` | date, required | when it was taken, or when taking it began |
| `endTime` | date or none | when taking it ended, for a dose taken over a span |
| `timeZoneIdentifier` | string or none | the IANA zone it was logged in (`Europe/Paris`) |
| `session` | reference or none | the session the dose belongs to |
| `substanceUID` | string or none | the substance's id in the Piru catalog |
| `displayNameSnapshot` | string or none | the title the dose was shown under when logged |
| `productName` | string or none | the brand it was logged by (`Concerta`) |
| `saltForm` | string or none | the salt or ester (`Citrate`, `HCl`) |
| `isomer` | string or none | `D`, `S`, `L` or `R` |
| `releaseForm` | string or none | `XR`, `IR` or `DEP` |
| `notes` | string or none | free text |
| `tagsRaw` | string or none | tags joined by `,` |
| `isBackgroundMed` | Boolean, required | a routine medication that opens no session of its own |
| `medSlotMinutes` | integer 0…1439 or none | the reminder slot it was ticked off for, in minutes after midnight |
| `isApproximate` | Boolean, required | `amount` is an estimate |
| `amountDeviation` | float ≥ 0 or none | the 1 of "10 ± 1 mg" |
| `isUnknownDose` | Boolean, required | the amount is not known |
| `relativeAmountRaw` | integer 1…5 or none | for an unknown amount: 1 a little, 3 the usual, 5 a lot |
| `isExcludedFromInventory` | Boolean, required | the dose does not draw from tracked stock |
| `volumeML` | float ≥ 0 or none | for a dose logged by volume |
| `abv` | float ≥ 0 or none | percent alcohol for a drink, otherwise `unit` per mL |
| `drinkName` | string or none | a name for the drink |
| `combinationName` | string or none | the combination product it was a component of (`Co-codamol`) |
| `injectionSiteRaw` | string or none | `<area>.<side>`: `abdomen`, `thigh`, `glute`, `ventrogluteal` or `arm`, then `left` or `right` |
| `locationName`, `latitude`, `longitude` | string, float, float, or none | a place |
| `hadGrapefruit` | Boolean or none | grapefruit was taken with it |
| `mealRaw` | string or none | `empty`, `light` or `full` |

- **`substance` is all a receiver needs.** A dose is stored and shown under that string
  whether or not the receiver knows the substance, and nothing is refused for an unknown one.
  For a substance in the Piru catalog it is the catalog's English name (`MDMA`, `Caffeine`).
- **`substanceUID`** is optional: the first block of the substance's InChIKey, 14 upper-case
  letters (`SHXWCVYOXRDMCX` for MDMA), or for a substance with no structure 14 characters
  that begin with a digit. A client without the catalog sends none.
- A dose belongs to at most one session. A linked device files its doses under sessions its
  own person created.

### `session`

| Field | Value | Meaning |
|---|---|---|
| `startDate` | date, required | the `timestamp` of its earliest dose |
| `title` | string or none | a title the person gave it |
| `note` | string or none | the session's summary |
| `sharedExperienceID` | UUID or none | the same id on sessions in different people's journals marks them as one shared occasion |
| `checkInIntervalMinutes` | float or none | check-in reminders: none for off, `60` hourly, `-1` for the times in `checkInOffsetsData` |
| `checkInOffsetsData` | bytes, required | a JSON array of minutes after the latest dose (`[30,90]`): ascending, each 5…1440, at most 12. Empty bytes for none |
| `checkInOffered` | Boolean, required | the person was offered check-ins |
| `checkInFollowsDoses` | Boolean, required | check-in times follow the doses |

A session holds no list of its doses: they are the records whose `session` names it. A client
without check-ins sends none, empty bytes, `false`, `false`.

### `sessionNote`

| Field | Value | Meaning |
|---|---|---|
| `timestamp` | date, required | the moment the note describes |
| `text` | string, required | free text, may be empty |
| `kindRaw` | string, required | `observation`, `checkIn` or `summary` |
| `session` | reference or none | the session it belongs to |
| `shulgin` | integer 0…4 or none | Shulgin rating, ± to ++++ |
| `mood`, `energy`, `social` | integer −3…3 or none | mood, energy, and wish for company |
| `worked` | integer −1…1 or none | whether a medication worked: less than usual, about right, more |
| `descriptors` | list of strings, required | effect ids from the Piru catalog, may be empty |
| `heartRate` | float or none | beats per minute |

## The write rule

- An owner device may create, edit and delete any record. Its new ids are random version 4
  UUIDs.
- A linked person in `writers` may create `dose`, `session` and `sessionNote` records whose id
  is **bound** to them, and may edit and delete those. Nothing else.

```
tag = SHA-256("glass.kagerou.piru.sync.author.v1\n" ‖ person id, 16 bytes)[0..8]
```

| Byte of the id | Value |
|---|---|
| 0–5 | `tag[0]` … `tag[5]` |
| 6 | `0x80 \| (tag[6] & 0x0F)` |
| 7 | `tag[7]` |
| 8 | `0x80 \| (r & 0x3F)` for a random `r` |
| 9–15 | random |

For person `22222222-2222-2222-2222-222222222222` the tag is `1c5e892f0e46ec37`, and with
random bits zero except the last the id is `1C5E892F-0E46-8C37-8000-000000000001`.

Every device enforces the rule at every merge, its own edits included. There is no trusted
party: a device that skips the check diverges from the others.

## Catch-up

Catch-up makes two devices' ledgers equal for the records both may see. It needs no history,
so a new device, or one offline longer than the relay keeps items, runs it and receives the
records that differ. One side is always an owner device.

Each step is canonical JSON signed under `glass.kagerou.piru.sync.reconcile.v1` and sealed as
`{"reconcile":{"_0":{"device","payload","signature"}}}`. The payload is one of three kinds.
All three carry `journal`, `device` (the sender, who signs) and `recipient` (the device the
message is for). A message that names another recipient is dropped.

| Kind | Also carries |
|---|---|
| `summary` | `types`: the record types compared, sorted. `buckets`: exactly 256 fingerprints |
| `prints` | `types`. `buckets`: the differing bucket numbers this message covers. `records`: `{"fingerprint","record"}` for every record the sender holds in them. `more`: `true` when further buckets differ |
| `state` | `changes`: the sender's state of some records. `requested`: record keys it wants the receiver's state of. `more`: `true` when another piece follows |

An empty array is written `[]`, and `more` is left out when it is not `true`. A fingerprint
is a 64-bit integer written as a lower-case hex string with no leading zeros.

```
key bytes          = lp(UTF-8 type) ‖ 01 ‖ id (16 bytes)
bucket             = FNV-1a(key bytes) >> 56
deleted record     = FNV-1a(key bytes ‖ DE)
any other record   = FNV-1a(key bytes ‖ 01
                       ‖ reading?(created) ‖ uuid?(author) ‖ reading?(hidden)
                       ‖ for each field, by name:       lp(name) ‖ digest (8) ‖ reading?(reading)
                       ‖ for each person in `writes`:    02 ‖ uuid?(person)
                             ‖ for each field, by name:  lp(name) ‖ digest (8) ‖ reading?(reading)
                       ‖ for each person in `deletions`: 03 ‖ uuid?(person) ‖ reading?(reading))
bucket fingerprint = XOR of its records' fingerprints, 0 when empty

uuid?(u)    = 00 when absent, else 01 ‖ 16 bytes
reading?(r) = 00 when absent, else 01 ‖ millis (8) ‖ counter (8) ‖ uuid?(device)
```

Only records that have `created` or `deleted`, and that the peer may see (the table below),
are counted.

People are taken in ascending order of id. For `dose` / `00000000-0000-0000-0000-000000000001`
the bucket is 16 and the deleted fingerprint is `0x41b0e4f74e92441e`.

**The exchange**, between initiator I and responder R:

1. I sends `summary` over the types it syncs and the records R may see.
2. If `types` lists a type R does not sync, R answers with a `summary` of its own over the
   types both sync, and the roles swap. Otherwise R sends `prints` for the buckets that
   differ. Empty `prints` means the two agree.
3. I compares R's record fingerprints with its own and sends `state`: its changes for the
   records R lacks or has different, and in `requested` the records it lacks or has different
   itself.
4. R merges, then answers with `state` for the requested records.
5. If `prints` had `more`, I starts again for the remaining buckets.

A `prints` message and a `state` message each hold at most 520,192 bytes, and a `state`
message at most 200 changes.

**A record's state as changes.** A deleted record is one change with `deleted`. A record the
owner created is one change with `created` and each winning field under its original reading.
A record a linked person created is one change per person in its `writes`, `deletions` or
`author`, by ascending person id: that person's writes as `fields`, `created` when they are
the author, and their deletion as `deleted`. A record with no creation has no state.

**Merging `state`.** A change's readings must all belong to one person. A linked device
forwards only its own person's writes; an owner device may forward anyone's. When a change's
device is unknown, an owner device forwards it, and its record id is bound to a person in
`writers`, the change is that person's.

**What each side shows the other:**

| Between | Records |
|---|---|
| two owner devices | every record |
| an owner device and an `everything` reader | every `dose`, `session` and `sessionNote`, deleted ones included |
| an owner device and a `sessions` reader | the sessions shared with that person, their doses and notes, and every record bound to that person |
| a linked device, toward an owner device | every record of the three types in its ledger |

In both directions with a linked device, records bound to a person who is in `writers`, not
in `readers`, and not the linked device's own person are left out.

A reader's device receives another reader's entries only this way. Readers never send to each
other.

**When.** A device starts a catch-up when sync starts and when it comes back to the
foreground: an owner device with every other device of the journal, a linked device with each
owner device. A new device sends none of its own edits until its first catch-up with an owner
device has finished.

## Read scope

- **`everything`:** every change to a `dose`, `session` or `sessionNote`.
- **`sessions`:** changes to the sessions shared with that person (a `sessionAudience` record
  names them, or the session carries a `sharedExperienceID` of one of their own sessions), to
  the doses and notes in those sessions, and to every record bound to that person.

An owner device sends each batch once per audience: whole to the owner's other devices,
narrowed to the three types for `everything` readers, and narrowed per person for `sessions`
readers. A narrowed batch keeps the `sequence` of the whole one and is signed again by the
same device, so a receiver cannot tell it from a whole batch. An audience with nothing left
gets nothing, and that number is a gap there.

A linked device sends its batches whole to the owner's devices and to its own person's other
devices.

## Test vectors

`sync-interop-vectors.json` holds two batch payloads in canonical form with every value kind,
inside signed and sealed envelopes. `protocol-doc-vectors.json` holds the digest, bound id and
fingerprint values quoted here.
