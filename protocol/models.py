"""Wire formats for the SealedAsyncInvite protocol.

Three message types exist on the wire:

    SealedInvite       inviter -> invitee   (sealed, bound, expiring, single-use)
    Acceptance         invitee -> inviter   (carries a consumption proof w/ epoch)
    DeviceRevocation   identity -> everyone (advances epoch by exactly +1)

Every message is a plain dataclass with ``to_dict`` / ``from_dict`` so it can be
serialised canonically, signed, and pushed through the simulated network.
"""

from __future__ import annotations

import time
import uuid
from dataclasses import dataclass, field
from typing import Any

from . import crypto


def _now() -> float:
    return time.time()


def new_id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex[:16]}"


# --------------------------------------------------------------------------- #
# Device certificate — binds a disposable Device Key to the long-term IK
# --------------------------------------------------------------------------- #


@dataclass
class DeviceCertificate:
    """IK's signed statement: "this device key is mine, at this epoch"."""

    identity_ed: str  # b64 Ed25519 identity public key
    identity_x: str  # b64 X25519 identity DH key (stable, survives recovery)
    device_ed: str  # b64 Ed25519 device public key (signing)
    device_x: str  # b64 X25519 device public key (key agreement)
    epoch: int
    issued_at: float
    sig: str = ""  # Ed25519 signature by the identity key

    def unsigned(self) -> dict[str, Any]:
        return {
            "identity_ed": self.identity_ed,
            "identity_x": self.identity_x,
            "device_ed": self.device_ed,
            "device_x": self.device_x,
            "epoch": self.epoch,
            "issued_at": self.issued_at,
        }

    def sign_with(self, ik_private) -> "DeviceCertificate":
        self.sig = crypto.b64e(crypto.sign(ik_private, crypto.canonical(self.unsigned())))
        return self

    def verify(self) -> bool:
        try:
            ik_pub = crypto.ed_pub_from_bytes(crypto.b64d(self.identity_ed))
            return crypto.verify(
                ik_pub, crypto.b64d(self.sig), crypto.canonical(self.unsigned())
            )
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned(), "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DeviceCertificate":
        return cls(
            identity_ed=d["identity_ed"],
            identity_x=d["identity_x"],
            device_ed=d["device_ed"],
            device_x=d["device_x"],
            epoch=int(d["epoch"]),
            issued_at=float(d["issued_at"]),
            sig=d.get("sig", ""),
        )


# --------------------------------------------------------------------------- #
# SealedInvite
# --------------------------------------------------------------------------- #


@dataclass
class SealedInvite:
    """An invitation sealed to one invitee, expiring, and single-use."""

    invite_id: str
    inviter: str  # b64 identity Ed25519 pub of the inviter
    invitee: str  # b64 identity Ed25519 pub of the invitee (binding)
    epoch: int  # inviter's device epoch at creation
    created_at: float
    expires_at: float
    ephemeral_x: str  # b64 ephemeral X25519 public key
    nonce: str  # b64 12-byte AEAD nonce
    ciphertext: str  # b64 sealed payload
    device_cert: DeviceCertificate
    sig: str = ""  # Ed25519 signature by the inviter's device key

    # -- authenticated header (also used as AEAD associated data) ----------- #
    def header(self) -> dict[str, Any]:
        return {
            "invite_id": self.invite_id,
            "inviter": self.inviter,
            "invitee": self.invitee,
            "epoch": self.epoch,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "ephemeral_x": self.ephemeral_x,
        }

    def aad(self) -> bytes:
        return crypto.canonical(self.header())

    def unsigned(self) -> dict[str, Any]:
        return {
            **self.header(),
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "device_cert": self.device_cert.to_dict(),
        }

    def sign_with(self, device_private) -> "SealedInvite":
        self.sig = crypto.b64e(crypto.sign(device_private, crypto.canonical(self.unsigned())))
        return self

    def verify_signature(self) -> bool:
        try:
            dev_pub = crypto.ed_pub_from_bytes(crypto.b64d(self.device_cert.device_ed))
            return crypto.verify(dev_pub, crypto.b64d(self.sig), crypto.canonical(self.unsigned()))
        except Exception:
            return False

    def is_expired(self, now: float | None = None) -> bool:
        return (now if now is not None else _now()) >= self.expires_at

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned(), "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "SealedInvite":
        return cls(
            invite_id=d["invite_id"],
            inviter=d["inviter"],
            invitee=d["invitee"],
            epoch=int(d["epoch"]),
            created_at=float(d["created_at"]),
            expires_at=float(d["expires_at"]),
            ephemeral_x=d["ephemeral_x"],
            nonce=d["nonce"],
            ciphertext=d["ciphertext"],
            device_cert=DeviceCertificate.from_dict(d["device_cert"]),
            sig=d.get("sig", ""),
        )


# --------------------------------------------------------------------------- #
# Acceptance — the consumption proof
# --------------------------------------------------------------------------- #


@dataclass
class Acceptance:
    """Proof that the invitee consumed an invitation, at a given device epoch."""

    invite_id: str
    invitee: str  # b64 identity Ed25519 pub
    epoch: int  # invitee's device epoch at consumption time
    accepted_at: float
    nonce: str  # b64 random, makes every proof unique
    device_cert: DeviceCertificate
    sig: str = ""  # Ed25519 signature by the invitee's device key

    def unsigned(self) -> dict[str, Any]:
        return {
            "invite_id": self.invite_id,
            "invitee": self.invitee,
            "epoch": self.epoch,
            "accepted_at": self.accepted_at,
            "nonce": self.nonce,
            "device_cert": self.device_cert.to_dict(),
        }

    def sign_with(self, device_private) -> "Acceptance":
        self.sig = crypto.b64e(crypto.sign(device_private, crypto.canonical(self.unsigned())))
        return self

    def verify_signature(self) -> bool:
        try:
            dev_pub = crypto.ed_pub_from_bytes(crypto.b64d(self.device_cert.device_ed))
            return crypto.verify(dev_pub, crypto.b64d(self.sig), crypto.canonical(self.unsigned()))
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned(), "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Acceptance":
        return cls(
            invite_id=d["invite_id"],
            invitee=d["invitee"],
            epoch=int(d["epoch"]),
            accepted_at=float(d["accepted_at"]),
            nonce=d["nonce"],
            device_cert=DeviceCertificate.from_dict(d["device_cert"]),
            sig=d.get("sig", ""),
        )


# --------------------------------------------------------------------------- #
# DeviceRevocation — recovery, advances the epoch by exactly +1
# --------------------------------------------------------------------------- #


@dataclass
class DeviceRevocation:
    """IK-signed statement retiring a device key and installing the next one."""

    identity: str  # b64 identity Ed25519 pub
    from_epoch: int
    to_epoch: int  # MUST equal from_epoch + 1
    revoked_device_ed: str  # b64 device key being retired
    new_device_cert: DeviceCertificate
    reason: str
    issued_at: float
    sig_ik: str = ""  # Ed25519 signature by the long-term identity key
    sig_device: str = ""  # Ed25519 signature by the new device key

    def unsigned(self) -> dict[str, Any]:
        return {
            "identity": self.identity,
            "from_epoch": self.from_epoch,
            "to_epoch": self.to_epoch,
            "revoked_device_ed": self.revoked_device_ed,
            "new_device_cert": self.new_device_cert.to_dict(),
            "reason": self.reason,
            "issued_at": self.issued_at,
        }

    def sign_with(self, ik_private, new_device_private) -> "DeviceRevocation":
        body = crypto.canonical(self.unsigned())
        self.sig_ik = crypto.b64e(crypto.sign(ik_private, body))
        self.sig_device = crypto.b64e(crypto.sign(new_device_private, body))
        return self

    def verify(self) -> bool:
        try:
            ik_pub = crypto.ed_pub_from_bytes(crypto.b64d(self.identity))
            body = crypto.canonical(self.unsigned())
            if not crypto.verify(ik_pub, crypto.b64d(self.sig_ik), body):
                return False
            dev_pub = crypto.ed_pub_from_bytes(crypto.b64d(self.new_device_cert.device_ed))
            if not crypto.verify(dev_pub, crypto.b64d(self.sig_device), body):
                return False
            if self.to_epoch != self.from_epoch + 1:
                return False
            if self.new_device_cert.epoch != self.to_epoch:
                return False
            if self.new_device_cert.identity_ed != self.identity:
                return False
            return self.new_device_cert.verify()
        except Exception:
            return False

    def to_dict(self) -> dict[str, Any]:
        return {**self.unsigned(), "sig_ik": self.sig_ik, "sig_device": self.sig_device}

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "DeviceRevocation":
        return cls(
            identity=d["identity"],
            from_epoch=int(d["from_epoch"]),
            to_epoch=int(d["to_epoch"]),
            revoked_device_ed=d["revoked_device_ed"],
            new_device_cert=DeviceCertificate.from_dict(d["new_device_cert"]),
            reason=d.get("reason", ""),
            issued_at=float(d["issued_at"]),
            sig_ik=d.get("sig_ik", ""),
            sig_device=d.get("sig_device", ""),
        )


# --------------------------------------------------------------------------- #
# Envelope used by the simulated network
# --------------------------------------------------------------------------- #


@dataclass
class Envelope:
    msg_type: str  # "SealedInvite" | "Acceptance" | "DeviceRevocation"
    sender: str  # b64 identity pub of the sender
    recipient: str  # b64 identity pub of the recipient ("*" = broadcast)
    payload: dict[str, Any]
    msg_id: str = field(default_factory=lambda: new_id("msg"))
    sent_at: float = field(default_factory=_now)

    def to_dict(self) -> dict[str, Any]:
        return {
            "msg_type": self.msg_type,
            "sender": self.sender,
            "recipient": self.recipient,
            "payload": self.payload,
            "msg_id": self.msg_id,
            "sent_at": self.sent_at,
        }
