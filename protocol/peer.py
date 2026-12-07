"""Peer state machine for the SealedAsyncInvite protocol.

A `Peer` owns exactly one long-term identity (IK) and one *current* device key
(DK) at a monotonically increasing epoch.  It knows a little about other peers
(their highest seen epoch + device key) and nothing more.

Design invariants enforced here
-------------------------------
1.  The IK private key never leaves the peer and is never used for anything
    except signing device certificates and revocations.
2.  The DK is disposable: recovery throws it away and installs a fresh one at
    ``epoch + 1``.
3.  An invitation is sealed to the invitee's *identity* DH key, so it survives
    the invitee's device recovery, but it is bound to that one identity, has a
    hard expiry, and can be consumed exactly once.
4.  Peers only ever store the highest epoch + device key they have seen.
5.  A consumption proof with a higher epoch supersedes an earlier one; a proof
    with an equal or lower epoch is a replay and is rejected.
6.  During a revocation there is a bounded window (the grace period) in which
    the old device key is still accepted, so in-flight messages are not lost.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable

from . import crypto
from .models import (
    Acceptance,
    DeviceCertificate,
    DeviceRevocation,
    Envelope,
    SealedInvite,
    new_id,
)

GRACE_SECONDS = 30.0
DEFAULT_INVITE_TTL = 300.0


def _now() -> float:
    return time.time()


# --------------------------------------------------------------------------- #
# Small value objects
# --------------------------------------------------------------------------- #


@dataclass
class KnownPeer:
    """What a peer remembers about somebody else: highest epoch + its DK."""

    identity: str
    epoch: int
    identity_x: str
    device_ed: str
    device_x: str
    cert: DeviceCertificate
    updated_at: float
    revoked_at: float | None = None  # when we learned the *previous* key died

    def in_grace(self, now: float | None = None) -> bool:
        if self.revoked_at is None:
            return False
        return ((now if now is not None else _now()) - self.revoked_at) < GRACE_SECONDS


@dataclass
class OutgoingInvite:
    invite: SealedInvite
    session_seed: str  # b64, sealed inside the invite
    status: str = "pending"  # pending | consumed | superseded | expired | revoked
    consumed_by_epoch: int | None = None
    consumed_at: float | None = None
    consumption_nonce: str | None = None
    superseded_epochs: list[int] = field(default_factory=list)


@dataclass
class IncomingInvite:
    invite: SealedInvite
    session_seed: str
    received_at: float
    status: str = "open"  # open | accepted | expired


@dataclass
class Session:
    peer: str  # b64 identity pub of the other side
    session_id: str
    key_fingerprint: str
    established_at: float
    epoch: int
    role: str  # "initiator" | "responder"


# --------------------------------------------------------------------------- #
# Peer
# --------------------------------------------------------------------------- #


class Peer:
    """One simulated endpoint: an identity plus its current device."""

    def __init__(self, name: str, log: Callable[[str, str, str], None] | None = None):
        self.name = name
        self._log = log or (lambda *a, **k: None)

        # --- long-term identity (never leaves this object) ----------------- #
        self.ik_private = crypto.new_ed25519()
        self.ik_public = crypto.ed_pub_bytes(self.ik_private)
        self.identity = crypto.b64e(self.ik_public)

        # Stable X25519 key derived from the IK seed: invitations are sealed to
        # this, so they survive device recovery.
        seed = self.ik_private.private_bytes_raw()
        self.identity_x_private = crypto.X25519PrivateKey.from_private_bytes(
            crypto.hkdf(seed, b"sealed-async-invite", b"identity-dh", 32)
        )
        self.identity_x_public = crypto.x_pub_bytes(self.identity_x_private)

        # --- current device (disposable) ----------------------------------- #
        self.epoch = 0
        self.device_ed_private = crypto.new_ed25519()
        self.device_x_private = crypto.new_x25519()
        self.device_cert = self._mint_cert(self.epoch)
        self.revoked_devices: list[dict[str, Any]] = []

        # --- what we know about the world ---------------------------------- #
        self.known: dict[str, KnownPeer] = {}
        self.outgoing: dict[str, OutgoingInvite] = {}
        self.incoming: dict[str, IncomingInvite] = {}
        self.sessions: dict[str, Session] = {}
        self.consumed: dict[str, dict[str, Any]] = {}  # invite_id -> proof record
        self.received_revocations: list[DeviceRevocation] = []

    # ------------------------------------------------------------------ #
    # Identity helpers
    # ------------------------------------------------------------------ #

    @property
    def short_id(self) -> str:
        return crypto.short_hash(self.ik_public, 10)

    @property
    def device_short(self) -> str:
        return crypto.short_hash(crypto.b64d(self.device_cert.device_ed), 10)

    def _mint_cert(self, epoch: int) -> DeviceCertificate:
        cert = DeviceCertificate(
            identity_ed=self.identity,
            identity_x=crypto.b64e(self.identity_x_public),
            device_ed=crypto.b64e(crypto.ed_pub_bytes(self.device_ed_private)),
            device_x=crypto.b64e(crypto.x_pub_bytes(self.device_x_private)),
            epoch=epoch,
            issued_at=_now(),
        )
        return cert.sign_with(self.ik_private)

    def _log_event(self, kind: str, detail: str) -> None:
        self._log(self.name, kind, detail)

    # ------------------------------------------------------------------ #
    # Learning about peers
    # ------------------------------------------------------------------ #

    def learn_peer(self, cert: DeviceCertificate) -> bool:
        """Store a peer's device cert, but only if it is newer than what we have.

        Returns True when the stored state actually advanced.
        """
        if not cert.verify():
            return False
        if cert.identity_ed == self.identity:
            return False
        current = self.known.get(cert.identity_ed)
        if current is not None and cert.epoch <= current.epoch:
            return False
        self.known[cert.identity_ed] = KnownPeer(
            identity=cert.identity_ed,
            epoch=cert.epoch,
            identity_x=cert.identity_x,
            device_ed=cert.device_ed,
            device_x=cert.device_x,
            cert=cert,
            updated_at=_now(),
            revoked_at=current.revoked_at if current else None,
        )
        return True

    def peer_label(self, identity: str) -> str:
        return crypto.short_hash(crypto.b64d(identity), 10)

    # ------------------------------------------------------------------ #
    # 1. Creating an invitation
    # ------------------------------------------------------------------ #

    def create_invite(
        self, invitee_identity: str, ttl: float = DEFAULT_INVITE_TTL
    ) -> SealedInvite:
        """Seal an invitation to one invitee identity, with a hard expiry."""
        if invitee_identity == self.identity:
            raise ValueError("cannot invite yourself")
        known = self.known.get(invitee_identity)
        if known is None:
            raise ValueError("unknown invitee: learn their device certificate first")

        # Sealing target is the invitee's *identity* DH key, not the device key,
        # so a device recovery does not invalidate outstanding invitations.
        invitee_identity_x = self._identity_dh_of(invitee_identity)

        ephemeral = crypto.new_x25519()
        shared = crypto.ecdh(ephemeral, invitee_identity_x)
        salt = crypto.b64d(self.identity) + crypto.b64d(invitee_identity)
        key = crypto.hkdf(shared, salt, b"sealed-invite-v1", 32)

        invite_id = new_id("inv")
        now = _now()
        session_seed = crypto.random_bytes(32)
        payload = {
            "invite_id": invite_id,
            "inviter": self.identity,
            "invitee": invitee_identity,
            "inviter_epoch": self.epoch,
            "session_seed": crypto.b64e(session_seed),
            "issued_at": now,
        }
        nonce = crypto.random_bytes(12)
        header = {
            "invite_id": invite_id,
            "inviter": self.identity,
            "invitee": invitee_identity,
            "epoch": self.epoch,
            "created_at": now,
            "expires_at": now + ttl,
            "ephemeral_x": crypto.b64e(crypto.x_pub_bytes(ephemeral)),
        }
        aad = crypto.canonical(header)
        ciphertext = crypto.aead_encrypt(key, nonce, crypto.canonical(payload), aad)

        invite = SealedInvite(
            invite_id=invite_id,
            inviter=self.identity,
            invitee=invitee_identity,
            epoch=self.epoch,
            created_at=now,
            expires_at=now + ttl,
            ephemeral_x=header["ephemeral_x"],
            nonce=crypto.b64e(nonce),
            ciphertext=crypto.b64e(ciphertext),
            device_cert=self.device_cert,
        ).sign_with(self.device_ed_private)

        self.outgoing[invite_id] = OutgoingInvite(
            invite=invite, session_seed=crypto.b64e(session_seed)
        )
        self._log_event(
            "invite.created",
            f"sealed invite {invite_id[-6:]} to {self.peer_label(invitee_identity)} "
            f"(ttl {int(ttl)}s, epoch {self.epoch})",
        )
        return invite

    def _identity_dh_of(self, identity: str) -> crypto.X25519PublicKey:
        """A peer's identity DH public key, taken from their signed certificate.

        The identity DH key is derived from the IK seed and published inside
        every device certificate (signed by the IK), so it is stable across
        device recoveries and cannot be forged.
        """
        known = self.known[identity]
        return crypto.x_pub_from_bytes(crypto.b64d(known.identity_x))

    # ------------------------------------------------------------------ #
    # 2. Receiving an invitation
    # ------------------------------------------------------------------ #

    def receive_invite(self, invite: SealedInvite) -> tuple[bool, str]:
        if invite.invitee != self.identity:
            return False, "invitation is bound to a different invitee"
        if not invite.verify_signature():
            return False, "bad invitation signature"
        if not invite.device_cert.verify():
            return False, "bad device certificate"
        if invite.is_expired():
            return False, "invitation expired"
        if invite.invite_id in self.incoming:
            return False, "duplicate invitation"

        # The inviter's device must be the one we know (or within grace).
        known = self.known.get(invite.inviter)
        if known is not None and invite.epoch < known.epoch and not known.in_grace():
            return False, "invitation signed by a revoked device epoch"

        try:
            ephemeral = crypto.x_pub_from_bytes(crypto.b64d(invite.ephemeral_x))
            shared = crypto.ecdh(self.identity_x_private, ephemeral)
            salt = crypto.b64d(invite.inviter) + crypto.b64d(self.identity)
            key = crypto.hkdf(shared, salt, b"sealed-invite-v1", 32)
            plaintext = crypto.aead_decrypt(
                key, crypto.b64d(invite.nonce), crypto.b64d(invite.ciphertext), invite.aad()
            )
        except Exception:
            return False, "could not unseal invitation (wrong recipient or tampered)"

        import json

        payload = json.loads(plaintext)
        if payload.get("invitee") != self.identity:
            return False, "sealed payload bound to a different invitee"

        self.learn_peer(invite.device_cert)
        self.incoming[invite.invite_id] = IncomingInvite(
            invite=invite,
            session_seed=payload["session_seed"],
            received_at=_now(),
        )
        self._log_event(
            "invite.received",
            f"unsealed invite {invite.invite_id[-6:]} from {self.peer_label(invite.inviter)}",
        )
        return True, "ok"

    # ------------------------------------------------------------------ #
    # 3. Accepting an invitation (consumption proof)
    # ------------------------------------------------------------------ #

    def accept_invite(self, invite_id: str) -> Acceptance:
        record = self.incoming.get(invite_id)
        if record is None:
            raise ValueError("no such incoming invitation")
        if record.status != "open":
            raise ValueError(f"invitation already {record.status}")
        if record.invite.is_expired():
            record.status = "expired"
            raise ValueError("invitation expired")

        proof = Acceptance(
            invite_id=invite_id,
            invitee=self.identity,
            epoch=self.epoch,
            accepted_at=_now(),
            nonce=crypto.b64e(crypto.random_bytes(16)),
            device_cert=self.device_cert,
        ).sign_with(self.device_ed_private)

        record.status = "accepted"
        self._log_event(
            "invite.accepted",
            f"consumption proof for {invite_id[-6:]} at epoch {self.epoch}",
        )
        return proof

    # ------------------------------------------------------------------ #
    # 4. Verifying a consumption proof (single-use rule)
    # ------------------------------------------------------------------ #

    def receive_acceptance(self, proof: Acceptance) -> tuple[bool, str]:
        record = self.outgoing.get(proof.invite_id)
        if record is None:
            return False, "unknown invitation"
        if proof.invitee != record.invite.invitee:
            return False, "proof from the wrong invitee"
        if not proof.verify_signature():
            return False, "bad proof signature"
        if not proof.device_cert.verify():
            return False, "bad device certificate"
        if proof.device_cert.identity_ed != proof.invitee:
            return False, "certificate does not belong to the invitee"

        # Device epoch must be one we accept: current, or old-but-in-grace.
        known = self.known.get(proof.invitee)
        if known is not None:
            if proof.epoch < known.epoch and not known.in_grace():
                return False, "proof signed by a revoked device epoch"
            if proof.epoch > known.epoch:
                self.learn_peer(proof.device_cert)

        # ---- single-use rule ------------------------------------------- #
        previous = self.consumed.get(proof.invite_id)
        if previous is not None:
            if proof.epoch > previous["epoch"]:
                # A higher epoch supersedes the earlier proof.
                record.superseded_epochs.append(previous["epoch"])
                record.status = "superseded"
                self._log_event(
                    "invite.superseded",
                    f"epoch {proof.epoch} proof supersedes epoch {previous['epoch']} "
                    f"for {proof.invite_id[-6:]}",
                )
            else:
                return False, (
                    f"replay: invite already consumed at epoch {previous['epoch']} "
                    f"(proof epoch {proof.epoch})"
                )

        self.consumed[proof.invite_id] = {
            "epoch": proof.epoch,
            "nonce": proof.nonce,
            "at": proof.accepted_at,
            "invitee": proof.invitee,
        }
        record.status = "consumed"
        record.consumed_by_epoch = proof.epoch
        record.consumed_at = proof.accepted_at
        record.consumption_nonce = proof.nonce

        # ---- establish the session ------------------------------------- #
        session_key = crypto.hkdf(
            crypto.b64d(record.session_seed),
            proof.invite_id.encode(),
            b"session-v1",
            32,
        )
        self.sessions[proof.invitee] = Session(
            peer=proof.invitee,
            session_id=new_id("ses"),
            key_fingerprint=crypto.short_hash(session_key, 16),
            established_at=_now(),
            epoch=proof.epoch,
            role="initiator",
        )
        self._log_event(
            "session.established",
            f"session with {self.peer_label(proof.invitee)} at epoch {proof.epoch}",
        )
        return True, "ok"

    def confirm_session(self, invite_id: str) -> Session:
        """Invitee side: derive the same session key after acceptance."""
        record = self.incoming[invite_id]
        session_key = crypto.hkdf(
            crypto.b64d(record.session_seed),
            invite_id.encode(),
            b"session-v1",
            32,
        )
        session = Session(
            peer=record.invite.inviter,
            session_id=new_id("ses"),
            key_fingerprint=crypto.short_hash(session_key, 16),
            established_at=_now(),
            epoch=self.epoch,
            role="responder",
        )
        self.sessions[record.invite.inviter] = session
        self._log_event(
            "session.established",
            f"session with {self.peer_label(record.invite.inviter)} at epoch {self.epoch}",
        )
        return session

    # ------------------------------------------------------------------ #
    # 5. Recovery: revocation + epoch advance
    # ------------------------------------------------------------------ #

    def recover(self, reason: str = "device lost") -> DeviceRevocation:
        """Retire the current device key and install a fresh one at epoch + 1."""
        old_epoch = self.epoch
        old_device_ed = self.device_cert.device_ed
        self.revoked_devices.append(
            {"epoch": old_epoch, "device_ed": old_device_ed, "revoked_at": _now()}
        )

        self.epoch = old_epoch + 1
        self.device_ed_private = crypto.new_ed25519()
        self.device_x_private = crypto.new_x25519()
        self.device_cert = self._mint_cert(self.epoch)

        revocation = DeviceRevocation(
            identity=self.identity,
            from_epoch=old_epoch,
            to_epoch=self.epoch,
            revoked_device_ed=old_device_ed,
            new_device_cert=self.device_cert,
            reason=reason,
            issued_at=_now(),
        ).sign_with(self.ik_private, self.device_ed_private)

        # Our own view of ourselves is authoritative.
        self._log_event(
            "device.recovered",
            f"epoch {old_epoch} -> {self.epoch}, new device {self.device_short}",
        )
        return revocation

    def receive_revocation(self, revocation: DeviceRevocation) -> tuple[bool, str]:
        if not revocation.verify():
            return False, "invalid revocation"
        if revocation.identity == self.identity:
            return False, "ignoring our own revocation"

        current = self.known.get(revocation.identity)
        if current is not None and revocation.to_epoch <= current.epoch:
            return False, f"stale revocation (have epoch {current.epoch})"

        # Mark the old key as revoked *now*: it stays usable for GRACE_SECONDS.
        self.known[revocation.identity] = KnownPeer(
            identity=revocation.identity,
            epoch=revocation.to_epoch,
            identity_x=revocation.new_device_cert.identity_x,
            device_ed=revocation.new_device_cert.device_ed,
            device_x=revocation.new_device_cert.device_x,
            cert=revocation.new_device_cert,
            updated_at=_now(),
            revoked_at=_now(),
        )
        self.received_revocations.append(revocation)
        self._log_event(
            "device.revoked",
            f"{self.peer_label(revocation.identity)} advanced "
            f"{revocation.from_epoch} -> {revocation.to_epoch} (grace {int(GRACE_SECONDS)}s)",
        )
        return True, "ok"

    # ------------------------------------------------------------------ #
    # Snapshot for the UI
    # ------------------------------------------------------------------ #

    def snapshot(self) -> dict[str, Any]:
        now = _now()
        return {
            "name": self.name,
            "identity": self.identity,
            "short_id": self.short_id,
            "epoch": self.epoch,
            "device_short": self.device_short,
            "device_ed": self.device_cert.device_ed,
            "device_x": self.device_cert.device_x,
            "revoked_count": len(self.revoked_devices),
            "known": [
                {
                    "identity": k.identity,
                    "label": self.peer_label(k.identity),
                    "epoch": k.epoch,
                    "device_short": crypto.short_hash(crypto.b64d(k.device_ed), 10),
                    "in_grace": k.in_grace(now),
                    "grace_left": max(0.0, GRACE_SECONDS - (now - k.revoked_at))
                    if k.revoked_at
                    else 0.0,
                }
                for k in sorted(self.known.values(), key=lambda x: x.epoch, reverse=True)
            ],
            "outgoing": [
                {
                    "invite_id": o.invite.invite_id,
                    "invitee": self.peer_label(o.invite.invitee),
                    "status": o.status,
                    "epoch": o.invite.epoch,
                    "expires_in": max(0.0, o.invite.expires_at - now),
                    "consumed_epoch": o.consumed_by_epoch,
                    "superseded": o.superseded_epochs,
                }
                for o in self.outgoing.values()
            ],
            "incoming": [
                {
                    "invite_id": i.invite.invite_id,
                    "inviter": self.peer_label(i.invite.inviter),
                    "status": i.status,
                    "expires_in": max(0.0, i.invite.expires_at - now),
                }
                for i in self.incoming.values()
            ],
            "sessions": [
                {
                    "peer": self.peer_label(s.peer),
                    "session_id": s.session_id,
                    "fingerprint": s.key_fingerprint,
                    "epoch": s.epoch,
                    "role": s.role,
                }
                for s in self.sessions.values()
            ],
        }
