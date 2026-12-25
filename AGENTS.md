# Agents

Rules for an agent changing this repo. [CONTRIBUTING.md](CONTRIBUTING.md) applies too.

## Never change the protocol without changing its version

The protocol is everything a client sends or reads: endpoints and methods, query parameters,
request and answer bodies, status codes and what each one means, headers, the signing strings
and mailbox ids in `wire/`, blob sizes, and any limit a client is built around. People run their
own relays, and every Piru build in the wild expects the protocol its version names. A relay that
changes underneath one breaks sync for its users, and nothing on the relay's side says so.

Every change to the protocol updates, in the same commit:

| What changed | Update |
|---|---|
| Something an existing Piru build would fail on: a field, endpoint or header removed or renamed, a new required field, a changed meaning or status code | Raise `ProtocolVersion` in `wire/version.go` |
| A new way to sign | Add the number to `AuthVersions` in `wire/version.go`, and keep accepting the old one |
| An addition existing builds ignore: a new optional field in an answer, a new endpoint | Keep `ProtocolVersion` and raise MINOR in `Release` |
| A fix that changes nothing a client sees | Raise PATCH in `Release` |

`Release` is in `internal/relay/version.go`. With any of these, also update README.md (the
Versions tables and the Interface section), the vectors in `wire/testdata/` when signing changes
(`docs/protocol/vectors/` holds a copy of the v2 file), part 1 of `docs/protocol` where it
restates the change, and the health tests that pin the answer.

When you cannot tell whether a change breaks an existing client, treat it as breaking and ask.

## Piru reads these numbers

The app refuses a relay whose `version` it does not know, and one whose `auth` lacks the version
the app signs with (`Piru/Data/Sync/SyncServerChoice.swift` in the
[Piru repo](https://github.com/kageroumado/piru)). Raising `ProtocolVersion` therefore cuts every
released Piru off from a relay that runs the new code. That takes two steps, in this order: first
ship a Piru that accepts both versions, then release the relay.

## Releasing

After the change is on `main`, tag the commit `v` + `Release` (`v1.1.0`) and create a GitHub
release with that title. Its notes say what changed for someone running a relay, and the protocol
and `auth` versions the release speaks.
