#!/bin/sh
# pfBlockerNG Core's iphole job (issue #1508, #4706): argv is punch, restore or delete, the table and the entry Core directs
exec /usr/local/bin/php -d display_errors=stderr -f /usr/local/pkg/pfblockerng/pfblockerng.inc core_iphole "$@"
