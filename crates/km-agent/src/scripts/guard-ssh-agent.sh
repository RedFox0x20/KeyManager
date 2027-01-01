#!/bin/sh
# Runs beside an agent of OpenSSH, and ends it when our agent closes the pipe. That
# also happens if our agent crashes.
#
# Prints: an empty line, once the socket of the agent is there

echo
read -r _
kill "$SSH_AGENT_PID"
