"""The simulation engine: peers + network + activity feed.

This is the only place that knows about *both* the protocol and the network.
The UI talks to this object and never touches crypto directly.
"""

from __future__ import annotations

import time
from typing import Any, Callable

from .models import Acceptance, DeviceRevocation, Envelope, SealedInvite
from .network import Network
from .peer import DEFAULT_INVITE_TTL, GRACE_SECONDS, Peer


class Engine:
    def __init__(self, seed: int | None = 7):
        self.network = Network(seed=seed)
        self.peers: dict[str, Peer] = {}  # name -> Peer
        self.feed: list[dict[str, Any]] = []
        self._feed_seq = 0
        self._listeners: list[Callable[[], None]] = []

    # ------------------------------------------------------------------ #
    # Feed / observers
    # ------------------------------------------------------------------ #

    def subscribe(self, fn: Callable[[], None]) -> None:
        self._listeners.append(fn)

    def _notify(self) -> None:
        for fn in list(self._listeners):
            try:
                fn()
            except Exception:
                pass

    def log(self, actor: str, kind: str, detail: str) -> None:
        self._feed_seq += 1
        self.feed.append(
            {
                "seq": self._feed_seq,
                "at": time.time(),
                "actor": actor,
                "kind": kind,
                "detail": detail,
            }
        )
        if len(self.feed) > 400:
            self.feed = self.feed[-400:]

    # ------------------------------------------------------------------ #
    # Peer management
    # ------------------------------------------------------------------ #

    def add_peer(self, name: str) -> Peer:
        if name in self.peers:
            raise ValueError(f"peer {name!r} already exists")
        peer = Peer(name, log=self.log)
        self.peers[name] = peer
        self.log(name, "identity.created", f"identity {peer.short_id} at epoch 0")
        self._notify()
        return peer

    def get(self, name: str) -> Peer:
        if name not in self.peers:
            raise ValueError(f"unknown peer {name!r}")
        return self.peers[name]

    def bootstrap(self, names: list[str]) -> None:
        """Create peers and let everyone learn everyone's certificate."""
        for n in names:
            if n not in self.peers:
                self.add_peer(n)
        for a in self.peers.values():
            for b in self.peers.values():
                if a is not b:
                    a.learn_peer(b.device_cert)
        self.log("network", "mesh.formed", f"{len(self.peers)} peers exchanged certificates")

    # ------------------------------------------------------------------ #
    # Protocol actions
    # ------------------------------------------------------------------ #

    def create_invite(
        self, inviter: str, invitee: str, ttl: float = DEFAULT_INVITE_TTL
    ) -> SealedInvite:
        a = self.get(inviter)
        b = self.get(invitee)
        invite = a.create_invite(b.identity, ttl=ttl)
        self._send(
            Envelope(
                msg_type="SealedInvite",
                sender=a.identity,
                recipient=b.identity,
                payload=invite.to_dict(),
            )
        )
        self._notify()
        return invite

    def accept_invite(self, invitee: str, invite_id: str) -> Acceptance:
        b = self.get(invitee)
        proof = b.accept_invite(invite_id)
        inviter_identity = b.incoming[invite_id].invite.inviter
        self._send(
            Envelope(
                msg_type="Acceptance",
                sender=b.identity,
                recipient=inviter_identity,
                payload=proof.to_dict(),
            )
        )
        # The invitee derives its side of the session immediately.
        b.confirm_session(invite_id)
        self._notify()
        return proof

    def recover(self, name: str, reason: str = "device lost") -> DeviceRevocation:
        peer = self.get(name)
        revocation = peer.recover(reason)
        for other in self.peers.values():
            if other is peer:
                continue
            self._send(
                Envelope(
                    msg_type="DeviceRevocation",
                    sender=peer.identity,
                    recipient=other.identity,
                    payload=revocation.to_dict(),
                )
            )
        self._notify()
        return revocation

    # ------------------------------------------------------------------ #
    # Network plumbing
    # ------------------------------------------------------------------ #

    def _send(self, envelope: Envelope) -> None:
        ok = self.network.send(envelope)
        if not ok:
            self.log(
                "network",
                "message.dropped",
                f"{envelope.msg_type} {envelope.msg_id[-6:]} lost in transit",
            )

    def _handler(self, envelope: Envelope) -> tuple[bool, str]:
        target = self._peer_by_identity(envelope.recipient)
        if target is None:
            return False, "no such recipient"
        try:
            if envelope.msg_type == "SealedInvite":
                invite = SealedInvite.from_dict(envelope.payload)
                ok, reason = target.receive_invite(invite)
            elif envelope.msg_type == "Acceptance":
                proof = Acceptance.from_dict(envelope.payload)
                ok, reason = target.receive_acceptance(proof)
            elif envelope.msg_type == "DeviceRevocation":
                revocation = DeviceRevocation.from_dict(envelope.payload)
                ok, reason = target.receive_revocation(revocation)
            else:
                return False, f"unknown message type {envelope.msg_type}"
        except Exception as exc:  # malformed payload
            return False, f"malformed: {exc}"

        self.log(
            target.name,
            f"message.{'accepted' if ok else 'rejected'}",
            f"{envelope.msg_type} from {self._label(envelope.sender)}"
            + ("" if ok else f" — {reason}"),
        )
        return ok, reason

    def _peer_by_identity(self, identity: str) -> Peer | None:
        for p in self.peers.values():
            if p.identity == identity:
                return p
        return None

    def _label(self, identity: str) -> str:
        for p in self.peers.values():
            if p.identity == identity:
                return p.name
        return identity[:8]

    def deliver_all(self) -> list[dict[str, Any]]:
        results = self.network.drain(self._handler, force=True)
        self._notify()
        return results

    def deliver_due(self) -> list[dict[str, Any]]:
        results = self.network.drain(self._handler, force=False)
        if results:
            self._notify()
        return results

    def set_chaos(self, delay: float, reorder: float, drop: float) -> None:
        self.network.set_chaos(delay, reorder, drop)
        self.log(
            "network",
            "chaos.set",
            f"delay≤{delay:.1f}s reorder≤{reorder:.1f}s drop={drop:.0%}",
        )
        self._notify()

    # ------------------------------------------------------------------ #
    # Snapshot
    # ------------------------------------------------------------------ #

    def snapshot(self) -> dict[str, Any]:
        return {
            "peers": [p.snapshot() for p in self.peers.values()],
            "feed": list(reversed(self.feed[-120:])),
            "pending": self.network.pending(),
            "chaos": {
                "delay": self.network.delay_range[1],
                "reorder": self.network.reorder_window,
                "drop": self.network.drop_rate,
            },
            "grace_seconds": GRACE_SECONDS,
        }
