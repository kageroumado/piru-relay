package wire

// ProtocolVersion is the version of the interface in README.md's Interface section: the endpoints,
// their bodies and answers, mailbox ids and the signing strings. GET /v1/health reports it as
// "version". It moves only when a client built for the current version would fail against the
// next one, since Piru refuses a relay whose protocol version it does not know. An addition that
// existing clients ignore, such as a new field in an answer, keeps it. A new way to sign moves
// AuthVersions instead.
const ProtocolVersion = 1

// AuthVersions are the signature versions this relay can check: 1 is AuthContext (Piru 1.18 and
// older), 2 is AuthContextV2. A relay reports in GET /v1/health the ones it is configured to accept.
var AuthVersions = []int{1, 2}
