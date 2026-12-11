# Palagos Cryptographic Protocol — Mathematical Foundations

This document provides a comprehensive mathematical specification of the cryptographic primitives, finite field arithmetic, signature verifications, key derivation hierarchies, and state transition equations used in the **Palagos P2P Communication Protocol**.

---

## Table of Contents

1. [Finite Field & Elliptic Curve Arithmetic (Curve25519 & X25519)](#1-finite-field--elliptic-curve-arithmetic-curve25519--x25519)
2. [Twisted Edwards Curves & Digital Signatures (Ed25519 / EdDSA)](#2-twisted-edwards-curves--digital-signatures-ed25519--eddsa)
3. [Key Derivation Algebra (HKDF-SHA256)](#3-key-derivation-algebra-hkdf-sha256)
4. [Authenticated Encryption with Associated Data (ChaCha20-Poly1305 AEAD)](#4-authenticated-encryption-with-associated-data-chacha20-poly1305-aead)
5. [Key Evolution Mathematics (Double Ratchet Engine)](#5-key-evolution-mathematics-double-ratchet-engine)
6. [Replay & Reordering: Skipped Message Keys](#6-replay--reordering-skipped-message-keys)
7. [Safety Numbers](#7-safety-numbers)

---

## 1. Finite Field & Elliptic Curve Arithmetic (Curve25519 & X25519)

Palagos utilizes Curve25519 for non-interactive and interactive key exchanges.

### Prime Field Definition

Curve25519 operates over the prime field $\mathbb{F}_p$, where $p$ is the Mersenne-like prime:

$$p = 2^{255} - 19$$

The order of the curve $E(\mathbb{F}_p)$ is $8 \cdot \ell$, where $\ell$ is a prime number of approximately $2^{252}$ bits:

$$\ell = 2^{252} + 27742317777372353535851937790883648493$$

### Montgomery Curve Form

The curve equation in Montgomery coordinates is defined by:

$$y^2 = x^3 + 486662 x^2 + x \pmod{2^{255} - 19}$$

where $A = 486662$ and $B = 1$.

### Generator Point $G$

The standard generator (base point) $G$ has $u$-coordinate $u = 9$.

### Key Agreement Mechanics (X25519)

Let Alice select a private scalar $a \in \mathbb{F}_p$ (clamped to ensure key security) and Bob select a private scalar $b \in \mathbb{F}_p$.

1. **Public Key Computation**:
   $$A = a \cdot G \quad (\text{Alice's Public Key})$$
   $$B = b \cdot G \quad (\text{Bob's Public Key})$$

2. **Shared Secret Agreement**:
   $$\text{Alice calculates: } S_{\text{alice}} = a \cdot B = a \cdot (b \cdot G) = (ab) \cdot G$$
   $$\text{Bob calculates: } S_{\text{bob}} = b \cdot A = b \cdot (a \cdot G) = (ba) \cdot G$$

Since scalar multiplication in abelian elliptic curve groups is commutative:

$$S_{\text{alice}} = S_{\text{bob}} = (ab) \cdot G$$

### Security Assumption (ECDLP)

Extracting the scalar $a$ from $A = a \cdot G$ requires solving the **Elliptic Curve Discrete Logarithm Problem (ECDLP)**. On Curve25519, Pollard's $\rho$ algorithm requires approximately $\sqrt{\pi \cdot \ell / 4} \approx 2^{128}$ group operations, making private key recovery mathematically computationally intractable.

---

## 2. Twisted Edwards Curves & Digital Signatures (Ed25519 / EdDSA)

For long-term identity authentication and packet header signatures, Palagos uses Ed25519 on the birationally equivalent twisted Edwards curve.

### Curve Form

$$-x^2 + y^2 = 1 - d x^2 y^2 \pmod{2^{255} - 19}$$

where $d = -\frac{121665}{121666} \pmod{2^{255}-19}$.

### Signature Generation Algorithm

To sign message $M$ using private key secret $K$:

1. Compute hash of private key secret $K$:
   $$\text{SHA-512}(K) = (a \parallel h)$$
   where $a$ is the 256-bit secret scalar and $h$ is a 256-bit prefix.

2. Generate deterministic nonce $r$:
   $$r = \text{SHA-512}(h \parallel M) \pmod \ell$$
   *(Deterministic nonce derivation prevents private key leakage caused by poor random number generators).*

3. Compute commitment point $R$:
   $$R = r \cdot G$$

4. Compute challenge scalar $k$:
   $$k = \text{SHA-512}(R \parallel A \parallel M) \pmod \ell$$
   where $A = a \cdot G$ is the public key.

5. Compute signature scalar $S$:
   $$S = (r + k \cdot a) \pmod \ell$$

6. Output 64-byte signature tuple $\sigma = (R, S)$.

### Verification Proof

The verifier receives signature $\sigma = (R, S)$, public key $A$, and message $M$. The verifier recomputes $k = \text{SHA-512}(R \parallel A \parallel M) \pmod \ell$ and checks:

$$S \cdot G \stackrel{?}{=} R + k \cdot A$$

**Proof of Verification Equivalence**:

$$S \cdot G = ((r + k \cdot a) \pmod \ell) \cdot G = (r \cdot G) + k \cdot (a \cdot G) = R + k \cdot A$$

---

## 3. Key Derivation Algebra (HKDF-SHA256 and HMAC-SHA256)

Palagos uses HKDF (RFC 5869) built on HMAC-SHA256 wherever a Diffie-Hellman output becomes key material.

### Stage 1: Extract

$$\text{PRK} = \text{HMAC-SHA256}(\text{Salt}, \text{IKM})$$

### Stage 2: Expand

$$\text{OKM} = T(1) \parallel T(2) \parallel \dots \parallel T(N), \quad T(i) = \text{HMAC-SHA256}(\text{PRK}, T(i-1) \parallel \text{info} \parallel i)$$

### Domain Separation Strings

| String | Where |
|---|---|
| `palagos-v1-ratchet` | `info` of the root-key KDF (every DH ratchet step, including the first) |
| `palagos-v1-safety-number` | prefix of the hash behind safety numbers |
| `palagos-v1-relay-login` | prefix of the challenge a client signs to log in to a relay |

The chain-key KDF needs no string: it is HMAC keyed by the chain key over a single constant byte, as in the Signal specification.

---

## 4. Authenticated Encryption with Associated Data (ChaCha20-Poly1305 AEAD)

Payloads are sealed with ChaCha20-Poly1305 (RFC 8439).

### ChaCha20 Matrix Operations

ChaCha20 maintains a state matrix of sixteen 32-bit words:

$$\begin{pmatrix}
c_0 & c_1 & c_2 & c_3 \\
k_0 & k_1 & k_2 & k_3 \\
k_4 & k_5 & k_6 & k_7 \\
b & n_0 & n_1 & n_2
\end{pmatrix}$$

where $c_i$ are constants, $k_i$ key words, $b$ block counter, and $n_i$ nonce words. State transitions run 20 rounds of quarter-round additions, rotations, and XOR operations.

### Poly1305 Polynomial Evaluation over $\mathbb{F}_{2^{130}-5}$

$$a = \left( \sum_{i=1}^{k} m_i r^{k-i+1} \right) + s \pmod{2^{130} - 5}$$

### Nonce

Every message key $MK_i$ encrypts one message, so in normal operation $(MK_i, \text{nonce})$ never repeats. The nonce is nevertheless 24 random bytes (XChaCha20), sent before the ciphertext: if the ratchet state ever goes back in time (a restored backup), the same $MK_i$ encrypts a second message, and only a fresh nonce keeps the two keystreams apart. With 192-bit random nonces, a collision under one key has probability about $q^2 / 2^{193}$ for $q$ messages, which is negligible.

### Associated Data

$$\text{AD} = \text{Prefix} \parallel \text{RatchetHeader} = (\text{Version} \parallel \text{Type} \parallel \text{Epoch} \parallel \text{SenderFP} \parallel \text{RecipientFP}) \parallel (DH_s \parallel PN \parallel N)$$

$$\text{Tag} = \text{Poly1305}_{r,s}\left( \text{AD} \parallel \text{pad} \parallel C \parallel \text{pad} \parallel |\text{AD}| \parallel |C| \right)$$

Changing any clear-text field changes the tag, so decryption fails before any plaintext is released.

---

## 5. Key Evolution Mathematics (Double Ratchet Engine)

Palagos follows the Signal Double Ratchet specification, giving **Forward Secrecy (FS)** and **Post-Compromise Security (PCS)**.

### KDFs

$$(RK', CK) = \text{HKDF}(\text{salt} = RK,\ \text{ikm} = \text{DH output},\ \text{info} = \text{"palagos-v1-ratchet"},\ L = 64)$$

$$CK_{i+1} = \text{HMAC-SHA256}(CK_i, \texttt{0x02}), \qquad MK_i = \text{HMAC-SHA256}(CK_i, \texttt{0x01})$$

### Initialization from the Handshake

Let $a$ and $b$ be the initiator's and responder's signed handshake keys. Both compute

$$(RK_0, CK_0) = \text{HKDF}(\text{salt} = \varnothing,\ \text{ikm} = \text{X25519}(a, B) = \text{X25519}(b, A))$$

The responder sends on $CK_0$ with $DH_s = b$. The initiator receives on $CK_0$ and immediately performs a sending step with a fresh key $a_1$:

$$(RK_1, CK_s) = \text{KDF}_{RK}(RK_0,\ \text{X25519}(a_1, B))$$

So either side may send first.

### Diffie-Hellman Ratchet Step

When a message carries a new peer key $DH_r'$:

1. $(RK_{j+1}, CK_r) = \text{KDF}_{RK}(RK_j,\ \text{X25519}(DH_s, DH_r'))$
2. Generate a new key pair $DH_s'$
3. $(RK_{j+2}, CK_s) = \text{KDF}_{RK}(RK_{j+1},\ \text{X25519}(DH_s', DH_r'))$

### One-Wayness

$$\text{Given } CK_{i+1}, \text{ computing } CK_i \text{ requires inverting HMAC-SHA256, taking } \sim 2^{256} \text{ operations.}$$

---

## 6. Replay & Reordering: Skipped Message Keys

Each message carries $(DH_s, PN, N)$: the sender's ratchet key, the length of its previous sending chain, and the message's index in the current chain. For an incoming $(DH, PN, N)$:

1. If $MK$ for $(DH, N)$ is stored as skipped, use it and delete it.
2. If $DH \neq DH_r$: derive and store the keys of indices $N_r, \dots, PN-1$ of the old chain, then perform the DH ratchet step.
3. Derive and store the keys of indices $N_r, \dots, N-1$ of the current chain.
4. If now $N_r \neq N$, the message is a **duplicate or expired**: reject.
5. Decrypt with $MK_N$.

A single message may force at most $\text{MaxSkip} = 1000$ derivations. Every step works on a copy of the state, committed only if the AEAD tag verifies: a forged or corrupted packet can neither desynchronize the session nor make it store keys. A replayed packet fails step 1 (key deleted) or step 4 (index already passed), so no separate replay window is needed.

---

## 7. Safety Numbers

For identity public keys $K_A, K_B$, let $h(K) = \text{SHA-512}(\text{"palagos-v1-safety-number"} \parallel K)$ and $d(K)$ be six 5-digit groups, group $g$ being the 40-bit integer $h(K)[5g : 5g+5] \bmod 10^5$. The safety number is

$$\text{SN} = \text{sort}\big(d(K_A),\ d(K_B)\big)$$

Each half carries $6 \log_2 10^5 \approx 99.7$ bits that depend on one key only. A man-in-the-middle who substituted $K_B$ with his own $K_M$ must find $d(K_M) = d(K_B)$, a second preimage costing $\sim 2^{99.7}$ key generations. Had both keys been hashed together into one short code, he could instead search for a collision between two functions of keys he controls on both sides, which costs only $\sim 2^{n/2}$.
