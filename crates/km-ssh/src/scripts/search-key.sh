#!/bin/sh
# Looks for a key in lists of keys. Runs on the host.
#
# Reads:  the key in Base64, then the names of the files, each on a line
# Prints: keymanager-list FILE, and the lines of this file with the key
#         keymanager-unreadable FILE, if nobody can tell whether it has the key
#         keymanager-end
# Ends with 4 if there is no key.

# In other languages, grep leaves out lines with letters that are not UTF-8.
LC_ALL=C
export LC_ALL

read -r key && [ -n "$key" ] || exit 4

# Whether file $1 is certainly missing. In a folder that is closed to us, nobody
# can tell.
is_missing() {
    place=$1
    while [ ! -e "$place" ] && [ ! -L "$place" ]; do
        place=$(dirname -- "$place")
    done
    [ "$place" != "$1" ] && [ -x "$place" ]
}

while IFS= read -r file; do
    if [ -r "$file" ]; then
        echo "keymanager-list $file"
        grep -hF -- "$key" "$file"
        # 1 means that there is no such line.
        [ $? -le 1 ] || echo "keymanager-unreadable $file"
    elif ! is_missing "$file"; then
        echo "keymanager-unreadable $file"
    fi
done
echo keymanager-end
