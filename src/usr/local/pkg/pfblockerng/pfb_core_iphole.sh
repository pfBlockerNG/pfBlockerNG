#!/bin/sh
# pfBlockerNG Core's iphole job (issue #1508): argv is punch or restore, the table and the address Core directs
exec /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_iphole "$@"
