# ADR 0002: Binary Wire Format & Header Binding

## Context
Textual serializations add parsing ambiguity and overhead. Clear-text header fields that the relay needs for routing could be altered in transit if nothing authenticates them.

## Decision
- We use a packed big-endian binary layout (`docs/protocol.md`): a 74-byte prefix (version, type, epoch, sender and recipient fingerprints) followed by a type-specific body.
- Handshake packets are signed over the prefix. Data packets authenticate `prefix ‖ ratchet header` as AEAD associated data.
- Version 2 (December 2026) dropped three things from version 1. The per-packet Ed25519 signature was redundant with the AEAD and made messages non-deniable. The global sequence number could not express reordering; it is replaced by the ratchet's `PN` and `N`.

## Consequences
- Any change to a header field makes authentication fail before plaintext is released.
- Each data packet is 65 bytes smaller: 138 bytes of fixed overhead (prefix, ratchet header and nonce), against 203 before.
- The random nonce was briefly dropped, since every key encrypts one message, then restored in version 3 after the security review in [ADR 0005](0005-security-review.md): it is what keeps a reused key harmless.
- The layout is fixed, so any change requires a new version number.
