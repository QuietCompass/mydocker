// Package mount coordinates owner-bound OverlayFS mounts below one private
// runtime directory. It treats persisted intent and live mountinfo evidence as
// complementary proofs: neither a path nor an intent file authorizes cleanup
// without matching host observation.
package mount
