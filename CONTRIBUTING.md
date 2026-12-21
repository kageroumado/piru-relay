# Contributing

Bug reports and fixes are welcome. The relay is frozen in scope: it stores sealed blobs,
delivers them and deletes them. A change that makes it parse, index or keep more is declined.

## Before a pull request

```bash
gofmt -l .                 # prints nothing
go vet ./...
go test -race ./...
deploy/install_test.sh
```

## Rules

- **The protocol is versioned.** A change to what a client sends or reads moves
  `wire.ProtocolVersion`, `wire.AuthVersions` or `relay.Release` in the same commit, as
  [AGENTS.md](AGENTS.md) says. README.md's Versions section lists them.
- **The wire is shared with the app.** A change to the signing string, a mailbox id, an endpoint
  or an answer changes Piru's Swift and Kotlin transports too. Change `wire/`, the vector in
  `wire/testdata/` and the Interface section of README.md in the same pull request, and say
  which app change goes with it.
- **Every bound has a test.** A new limit, expiry or refusal comes with a test that reaches it,
  using the injectable clock in `internal/relay/relay_test.go`.
- **README.md stays true.** What the relay stores and for how long is a promise to users. A
  change to a table, a column or a retention time updates "What the relay sees" in the same
  commit.
- **Logs carry no identifiers.** No mailbox id, address, push token or blob in a log line, an
  error or a stats count.
- **Comments say what the code does.** The history is in the commit message.

Security reports go through [SECURITY.md](SECURITY.md), never a public issue.

By contributing you agree that your work is licensed under GPL-3.0-only.
