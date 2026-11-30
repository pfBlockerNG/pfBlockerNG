"""Issue #3517: SafeSearch's chase through the REAL Go gateway, the REAL decider and a real Unbound (Docker).

A target with 94 addresses does not fit a datagram: Unbound truncates the chase it is asked over UDP. The gateway asks
a plain-UDP client's chase again over TCP, so the decider sees the target's real addresses, builds the answer, and
holds it to the client's UDP size; a TCP client's answer is not held to one.
"""

from __future__ import annotations

from test_gateway_e2e import Running, _answers, acl_text, gateway, gateway_binary  # noqa: F401  (fixtures)
from test_integration_unbound import (  # noqa: F401
    ALLOWED_CLIENT,
    ALLOWED_CLIENT_TCP,
    BIG_ADDRESSES,
    RunningUnbound,
    unbound,
)
