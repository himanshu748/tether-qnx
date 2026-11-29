#!/bin/sh
# Ask telemetryd to run its fixed permission check: attaching the test path
# /dev/tether-check, which it never does during normal work.
printf 'CHECK\n' > /var/telemetry/ctl
