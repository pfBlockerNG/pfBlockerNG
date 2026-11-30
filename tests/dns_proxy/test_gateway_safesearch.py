"""SafeSearch's chase through the REAL Go gateway, the REAL decider and a real Unbound (Docker): a target the chase
finds no address for gives the client the module's baked address, over either transport. test_gateway_chase.py has
the target that is too big for a datagram; test_gateway_e2e.py the redirect itself.
"""

from __future__ import annotations

from test_gateway_e2e import Running, _answers, acl_text, gateway, gateway_binary  # noqa: F401  (fixtures)
from test_integration_unbound import ALLOWED_CLIENT, ALLOWED_CLIENT_TCP, RunningUnbound, unbound  # noqa: F401
