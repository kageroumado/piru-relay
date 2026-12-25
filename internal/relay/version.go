package relay

// Release is this program's version, MAJOR.MINOR.PATCH, tagged vMAJOR.MINOR.PATCH in git and
// reported in GET /v1/health as "release" and by piru-relay -version. Every release that changes
// what the relay does moves it: PATCH for a fix, MINOR for something new that existing clients
// keep working with, MAJOR when the protocol version or a signature version is dropped.
const Release = "1.2.0"
