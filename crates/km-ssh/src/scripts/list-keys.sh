#!/bin/sh
# Prints the keys that can log in to the account on a host, and the public keys that
# the account has itself. Runs on the host.
#
# Prints: keymanager-list, and the lines of the list, each after a colon
#         keymanager-keys, and for each public key `=` with the name of its file
#         without `.pub`, and then its first line after a colon
#         keymanager-end
# Ends with 5 if the list cannot be read.
#
# With the colon, nothing in a file can be taken for one of our own lines.

# In other languages, sed stops at letters that are not UTF-8.
LC_ALL=C
export LC_ALL
list=~/.ssh/authorized_keys

echo keymanager-list
if [ -e "$list" ]; then
    sed 's/^/:/' "$list" || exit 5
    # The last line may have no end.
    echo
fi

echo keymanager-keys
for file in ~/.ssh/*.pub; do
    case $file in
    *-cert.pub) continue ;;
    esac
    if [ -f "$file" ] && [ -r "$file" ]; then
        echo "=$(basename "$file" .pub)"
        sed -n '1s/^/:/p' "$file"
        echo
    fi
done
echo keymanager-end
