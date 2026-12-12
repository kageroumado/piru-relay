package relay

import "filippo.io/edwards25519"

// smallOrder reports whether pub is not a usable Ed25519 public key: it does not decode to a
// curve point, or it decodes to one of the eight points of small order ([8]A is the identity).
// crypto/ed25519 accepts a small-order key, and for one such key a single fixed signature
// verifies over every message, so anyone could act as that key's mailbox.
//
// The check decodes with filippo.io/edwards25519, the upstream of the edwards25519 package
// crypto/ed25519 itself uses, so it accepts exactly the encodings the verifier accepts,
// non-canonical ones included; a hand-kept list of encodings would have to reproduce those
// rules byte for byte.
func smallOrder(pub []byte) bool {
	p, err := new(edwards25519.Point).SetBytes(pub)
	if err != nil {
		return true
	}
	return new(edwards25519.Point).MultByCofactor(p).Equal(edwards25519.NewIdentityPoint()) == 1
}
