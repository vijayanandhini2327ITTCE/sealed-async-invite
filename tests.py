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
