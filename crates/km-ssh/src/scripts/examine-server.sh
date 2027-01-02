#!/bin/sh
# Tells what is needed to know about an account and the SSH server of a host.
# Runs on the host.
#
# Prints: keymanager-user, and the name of the user
#         keymanager-home, and the home directory
#         keymanager-nixos, if the system is NixOS
#         keymanager-link, and where the list of keys really is
#         keymanager-settings, and the settings of the server
#         keymanager-end
#
# The files with settings come in the order in which they are usually included,
# each followed by `Match all`, which ends a section of that file.

echo keymanager-user
id -un
echo keymanager-home
echo "$HOME"
if [ -e /etc/NIXOS ]; then
    echo keymanager-nixos
fi
echo keymanager-link
readlink -f ~/.ssh/authorized_keys

echo keymanager-settings
for file in /etc/ssh/sshd_config.d/*.conf /etc/ssh/sshd_config; do
    if [ -r "$file" ]; then
        cat "$file"
        echo
        echo Match all
    fi
done
echo keymanager-end
