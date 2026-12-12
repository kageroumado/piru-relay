# Security Policy

The relay carries sealed changes between Piru devices. It holds ciphertext and the metadata
README.md lists under "What the relay sees", for the times given there. Reports on anything that
breaks those statements are welcome.

## Reporting a vulnerability

Please report privately, never as a public issue:

- GitHub's [private vulnerability reporting](https://github.com/kageroumado/piru-relay/security/advisories/new), or
- [@kageroumado on X](https://x.com/kageroumado).

Include what you found, the commit you tested, and steps to reproduce. Expect an answer within a
few days. Once a fix is deployed you are credited, or kept anonymous if you prefer.

## In scope

- **Reading, deleting or forging for another mailbox:** a request that reads or acknowledges
  items of a mailbox whose key the caller does not hold, sends under another mailbox's id, or
  replays an accepted request.
- **The relay keeping more than it says:** metadata stored longer or more precisely than
  README.md states, or an identifier (mailbox id, address, push token) reaching a log.
- **One caller exhausting the host or locking others out:** disk, memory, long-polls or push
  wakes taken past the documented bounds.
- **Join slots:** a third party reading or joining a slot, or reusing a spent code.

How a blob is sealed, who may read a journal and how devices admit each other are the app's
side: report those to [Piru](https://github.com/kageroumado/piru/security/advisories/new).

Test against a relay you run yourself (`go run ./cmd/piru-relay -data /tmp/piru-relay-dev`),
never against `relay.kagerou.glass`.
