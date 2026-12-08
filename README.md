# SealedAsyncInvite — live web build

A **browser-native** build of the SealedAsyncInvite protocol. No server, no build
step, no network calls: open `index.html` and the whole simulation runs locally.

This is the deployable counterpart to the Python reference implementation in the
repository root. Same wire formats, same canonical encoding, same rules — ported
to `@noble/curves` + `@noble/ciphers` so it runs anywhere a browser does.

## Run it

**Locally** — any static server (ES modules need `http://`, not `file://`):

```bash
python3 -m http.server 8099
# → http://localhost:8099
```

**Tests** — the same 12 conformance tests, in Node:

```bash
node tests.mjs        # → 12/12 passed
```

Or click **Run tests** in the UI — it runs the identical suite in the page.

## Files

```
index.html      dark glassmorphic control room (markup + all CSS)
app.js          UI controller — presentation only, no protocol logic
protocol.js     the protocol: crypto, models, peer state machine, network, engine
tests.mjs       12 conformance tests (Node + in-page)
vendor/noble.js self-contained 47 KB bundle of @noble/curves + @noble/hashes + @noble/ciphers
```

`protocol.js` is a line-for-line port of `protocol/{crypto,models,peer,network,engine}.py`.
`app.js` never touches a key or a ciphertext — it calls engine actions and renders
`engine.snapshot()`, exactly like the NiceGUI app.

## Crypto

| Primitive | Use |
|---|---|
| Ed25519 | IK signatures, device-key signatures, consumption proofs |
| X25519 | sealing invitations, session key agreement |
| HKDF-SHA256 | identity DH derivation, invite sealing key, session key |
| ChaCha20-Poly1305 | the sealed invite payload, with the signed header as AAD |

The IK's X25519 key is derived from the IK seed via HKDF, so it is **stable across
device recovery** — an outstanding invitation survives the invitee replacing their
device. The DK is disposable and versioned by epoch.

## Rules → code

| Rule | Where |
|---|---|
| Bound to one invitee | `Peer.receiveInvite` — identity check + sealed-payload check |
| Hard expiry | `expires_at` in the signed header and the AEAD AAD |
| Single-use, first proof wins | `consumed` map gate in `receiveAcceptance` |
| Higher epoch supersedes | `proof.epoch > previous.epoch` → supersede, else replay-reject |
| Recovery = revocation, epoch +1 | `to_epoch === from_epoch + 1` checked in `DeviceRevocation.verify` |
| Store only highest epoch + DK | `learnPeer` / `receiveRevocation` ignore `epoch <= current` |
| Bounded inconsistency | `inGrace()` — 30 s window, shown as a live countdown bar |

## UI

Header metrics, a numbered 5-step control panel (create identity → seal invite →
consume & prove → revoke device → network), peer cards side-by-side showing IK
hash, epoch badge, device-key status, known peers with grace bars, invitation
status chips and session fingerprints, plus a colour-coded activity timeline.

One-click **Chaos burst** (delay ≤2 s, reorder ≤2 s, 10 % loss), **Deliver all**,
**Run demo**, and **Reset**.

## Limitations

In-memory only: reloading the page resets every peer. No persistence, no transport
encryption, no rate limiting. It is a protocol prototype, not a production
messaging system.
