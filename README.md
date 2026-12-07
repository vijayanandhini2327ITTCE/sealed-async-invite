# SealedAsyncInvite

Asynchronous, sealed, single-use invitations with device-epoch recovery.

A production-quality prototype of the SealedAsyncInvite protocol: a long-term
Ed25519 identity key, disposable epoch-versioned device keys, invitations that
are sealed to one invitee with a hard expiry and consumed exactly once, and
recovery by device revocation that advances the epoch by exactly +1.

## Run it

```bash
pip install -r requirements.txt
python app.py          # then open http://localhost:8081
python tests.py        # 12/12 conformance tests
```

## Architecture

A hard boundary separates protocol from UI: `app.py` never touches a key or a
ciphertext — it calls engine actions and renders `engine.snapshot()`.

```
app.py                 NiceGUI dark control room (presentation only)
tests.py               12 protocol conformance tests
protocol/
  crypto.py            Ed25519, X25519, HKDF-SHA256, ChaCha20-Poly1305
  models.py            SealedInvite, Acceptance, DeviceRevocation, DeviceCertificate
  peer.py              peer state machine — every protocol rule lives here
  network.py           opportunistic delivery (delay / reorder / drop)
  engine.py            peers + network + activity feed
```

The IK (Ed25519) is long-term and only ever signs device certificates and
revocations; it also derives a stable X25519 identity key via HKDF, which is
what invitations are sealed to — so a device recovery never invalidates an
outstanding invite. The DK (Ed25519 + X25519) is disposable and versioned by
epoch, and signs every `SealedInvite` and `Acceptance`. Sealing is
ephemeral-static X25519 → HKDF → ChaCha20-Poly1305 with the signed invite
header as AAD.

## Rules → code

| Rule | Enforced in |
|---|---|
| Bound to one invitee | `receive_invite` (identity check + sealed payload check) |
| Hard expiry | `expires_at` inside the signed header and the AEAD AAD |
| Single-use, first proof wins | `consumed[invite_id]` gate in `receive_acceptance` |
| Higher epoch supersedes | `proof.epoch > previous["epoch"]` → supersede, else replay-reject |
| Recovery = revocation, epoch +1 | `to_epoch == from_epoch + 1` checked cryptographically in `DeviceRevocation.verify` |
| Store only highest epoch + DK | `learn_peer` / `receive_revocation` ignore `epoch <= current` |
| Bounded inconsistency | `KnownPeer.in_grace` — 30 s window, shown as a live countdown bar |

## UI

Dark glassmorphic control room: header with live metrics, a numbered 5-step
control panel (add identity → seal invite → consume & prove → revoke device →
network), peer cards side-by-side showing IK hash, epoch badge, DK status,
known peers with grace bars, invitation status chips and session fingerprints,
plus a colour-coded activity timeline. One-click **Chaos burst** (delay +
reorder + 10% loss), **Deliver all**, and **Run demo**.

## Limitations

In-memory prototype: keys live in process memory, with no persistence,
transport encryption or rate limiting. Next steps: persistence, session
re-keying after recovery, fuzz testing, and side-by-side diff views.
