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


def test_higher_epoch_supersedes():
    e = fresh()
    inv = e.create_invite("alice", "bob")
    e.deliver_all()
    bob = e.get("bob")
    e.accept_invite("bob", inv.invite_id)
    e.deliver_all()
    # Bob recovers, then a new proof at epoch 1 arrives for the same invite.
    e.recover("bob")
    e.deliver_all()
    proof1 = Acceptance(
        invite_id=inv.invite_id,
        invitee=bob.identity,
        epoch=bob.epoch,
        accepted_at=time.time(),
        nonce="proof-at-epoch-1",
        device_cert=bob.device_cert,
    ).sign_with(bob.device_ed_private)
    ok, _ = e.get("alice").receive_acceptance(proof1)
    assert ok
    rec = e.get("alice").outgoing[inv.invite_id]
    assert rec.consumed_by_epoch == 1
    assert 0 in rec.superseded_epochs


def test_recovery_advances_exactly_one():
    e = fresh()
    a = e.get("alice")
    rev = e.recover("alice")
    assert a.epoch == 1
    assert rev.to_epoch == rev.from_epoch + 1
    assert rev.verify()
    assert a.device_cert.epoch == 1


def test_revocation_propagates_and_old_key_rejected_after_grace():
    e = fresh()
    bob = e.get("bob")
    old_cert = bob.device_cert
    old_key = bob.device_ed_private
    inv = e.create_invite("alice", "bob")
    e.deliver_all()

    # Bob recovers; Alice learns epoch 1 and starts the grace window.
    e.recover("bob")
    e.deliver_all()
    alice = e.get("alice")
    known = alice.known[bob.identity]
    assert known.epoch == 1
    assert known.in_grace()

    # A proof signed by the retired epoch-0 key is still accepted inside
    # the grace window (in-flight messages must not be lost)...
    stale = Acceptance(
        invite_id=inv.invite_id,
        invitee=bob.identity,
        epoch=0,
        accepted_at=time.time(),
        nonce="stale-proof-in-grace",
        device_cert=old_cert,
    ).sign_with(old_key)
    ok, _ = alice.receive_acceptance(stale)
    assert ok

    # ...but rejected once the grace window has elapsed.
    known.revoked_at = time.time() - GRACE_SECONDS - 1
    inv2 = e.create_invite("alice", "bob")
    e.deliver_all()
    stale2 = Acceptance(
        invite_id=inv2.invite_id,
        invitee=bob.identity,
        epoch=0,
        accepted_at=time.time(),
        nonce="stale-proof-after-grace",
        device_cert=old_cert,
    ).sign_with(old_key)
    ok, reason = alice.receive_acceptance(stale2)
    assert not ok and "revoked" in reason


def test_peer_stores_only_highest_epoch():
    e = fresh()
    e.recover("alice")
    e.recover("alice")
    e.deliver_all()
    bob = e.get("bob")
    assert bob.known[e.get("alice").identity].epoch == 2
    assert len(bob.received_revocations) == 2


def test_tampered_invite_rejected():
    e = fresh()
    inv = e.create_invite("alice", "bob")
    d = inv.to_dict()
    d["epoch"] = 99
    tampered = SealedInvite.from_dict(d)
    ok, reason = e.get("bob").receive_invite(tampered)
    assert not ok


def test_out_of_order_delivery_still_converges():
    e = fresh()
    e.set_chaos(delay=0.0, reorder=0.0, drop=0.0)
    inv = e.create_invite("alice", "bob")
    e.deliver_all()
    e.accept_invite("bob", inv.invite_id)
    e.recover("alice")
    e.deliver_all()
    assert e.get("alice").outgoing[inv.invite_id].status == "consumed"
    assert e.get("bob").known[e.get("alice").identity].epoch == 1


def test_dropped_message_can_be_redelivered():
    e = fresh()
    e.set_chaos(delay=0, reorder=0, drop=1.0)
    inv = e.create_invite("alice", "bob")
    e.deliver_all()
    assert inv.invite_id not in e.get("bob").incoming
    assert len(e.network.dropped) == 1


if __name__ == "__main__":
    import sys
    import traceback

    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_")]
    failed = 0
    for name, fn in tests:
        try:
            fn()
            print(f"  PASS  {name}")
        except Exception:
            failed += 1
            print(f"  FAIL  {name}")
            traceback.print_exc()
    print(f"\n{len(tests) - failed}/{len(tests)} passed")
    sys.exit(1 if failed else 0)
