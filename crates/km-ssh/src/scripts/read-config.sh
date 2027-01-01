#!/bin/sh
# Prints the SSH configuration of the account on a host. Runs on the host.
#
# Prints: keymanager-config, and how the file is: `missing`, `linked` if another
#         program manages it, or its checksum for write-config.sh
#         the contents of the file
#         keymanager-end, always on a line of its own
# Ends with 5 if the file cannot be read.

config=~/.ssh/config

if [ -L "$config" ]; then
    echo keymanager-config linked
elif [ ! -e "$config" ]; then
    echo keymanager-config missing
else
    sum=$(cksum <"$config") || exit 5
    echo "keymanager-config $sum"
    cat "$config" || exit 5
fi
echo
echo keymanager-end
