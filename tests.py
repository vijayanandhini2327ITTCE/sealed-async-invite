"""Protocol conformance tests."""

from __future__ import annotations

import time

from protocol.engine import Engine
from protocol.models import Acceptance, DeviceRevocation, SealedInvite
from protocol.peer import GRACE_SECONDS


def fresh(n=3):
    e = Engine(seed=1)
    e.bootstrap(["alice", "bob", "carol"][:n])
    return e


def test_identity_and_epoch_start():
    e = fresh()
    a = e.get("alice")
    assert a.epoch == 0
    assert a.device_cert.verify()
    assert a.identity_x_public


def test_invite_roundtrip_establishes_session():
    e = fresh()
    inv = e.create_invite("alice", "bob")
    e.deliver_all()
    assert inv.invite_id in e.get("bob").incoming
    e.accept_invite("bob", inv.invite_id)
    e.deliver_all()
    assert e.get("alice").outgoing[inv.invite_id].status == "consumed"
    sa = e.get("alice").sessions[e.get("bob").identity]
    sb = e.get("bob").sessions[e.get("alice").identity]
    assert sa.key_fingerprint == sb.key_fingerprint


def test_invite_bound_to_invitee():
    e = fresh()
    inv = e.create_invite("alice", "bob")
    ok, reason = e.get("carol").receive_invite(inv)
    assert not ok and "different invitee" in reason


def test_invite_expiry():
    e = fresh()
    inv = e.create_invite("alice", "bob", ttl=0.01)
    time.sleep(0.05)
    ok, reason = e.get("bob").receive_invite(inv)
    assert not ok and "expired" in reason


def test_single_use_replay_rejected():
    e = fresh()
    inv = e.create_invite("alice", "bob")
    e.deliver_all()
    proof = e.accept_invite("bob", inv.invite_id)
    e.deliver_all()
    ok, reason = e.get("alice").receive_acceptance(proof)
    assert not ok and "replay" in reason
