#!/bin/sh
# Prints a file of the SSH configuration of the account on a host. Runs on the host.
#
# Reads:  the name of the file in ~/.ssh
# Prints: keymanager-config, and how the file is: `missing`, `managed` if it is
#         read-only or a link, or its checksum for write-config.sh
#         the contents of the file
#         keymanager-end, always on a line of its own
# Ends with 4 if the input is not complete, and 5 if the file cannot be read.

read -r name && [ -n "$name" ] || exit 4
config=~/.ssh/$name

if [ -L "$config" ] || { [ -e "$config" ] && [ ! -w "$config" ]; }; then
    echo keymanager-config managed
    # It may lead nowhere.
    if [ -e "$config" ]; then
        cat "$config" || exit 5
    fi
elif [ ! -e "$config" ]; then
    echo keymanager-config missing
else
    sum=$(cksum <"$config") || exit 5
    echo "keymanager-config $sum"
    cat "$config" || exit 5
fi
echo
echo keymanager-end
