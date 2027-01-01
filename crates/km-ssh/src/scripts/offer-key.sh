#!/bin/sh
# Prints the public key of the account on a host, and creates a key if that is
# wanted. The private key never leaves the host. Runs on the host.
#
# Reads these lines:
#   1. `find`, or `make` to create a key if there is none
#   2. the file name for a new key
#   3. the options for ssh-keygen
#   4. `usual`, or `exact` if the user chose the name: then no other file counts
#   5. the keys of the user's computer in Base64, with spaces between them
#   6. the passphrase for a new key, which is empty for none
# Prints: keymanager-found or keymanager-created, the name of the file and the
#         public key; or only keymanager-none
#         keymanager-end
# Ends with 4 if the input is not complete, 5 if no key can be created or read,
# and 6 if another file has the name that the user chose.
#
# A copy of a key of the user's computer does not count, so that each direction
# has a key of its own. Without a name from the user, only those that OpenSSH
# tries by itself count, so that the host needs no configuration.

umask 077
read -r mode &&
    read -r name &&
    read -r options &&
    read -r names &&
    read -r ours &&
    IFS= read -r passphrase || exit 4
folder=~/.ssh
mkdir -p "$folder" || exit 5

# Whether the public key in file $1 is none of the user's computer.
is_own() {
    for key in $ours; do
        if grep -qF -- "$key" "$1"; then
            return 1
        fi
    done
}

# Whether the key $1 is there and can be offered. OpenSSH 10.4 and 10.5 create
# post-quantum keys in an experimental format, which nobody else reads.
is_usable() {
    [ -f "$folder/$1" ] &&
        [ -f "$folder/$1.pub" ] &&
        ! grep -q '^ssh-mldsa44-ed25519@' "$folder/$1.pub" &&
        is_own "$folder/$1.pub"
}

# Finds the key that counts, and sets `found` to its name.
search() {
    if [ "$names" = exact ]; then
        found=$name
        is_usable "$found"
        return
    fi
    for found in "$name" id_mldsa44_ed25519 id_ed25519 id_ecdsa id_rsa; do
        if is_usable "$found"; then
            return 0
        fi
    done
    return 1
}

# Whether OpenSSH here can create a key with the options $1 in the final format.
is_supported() {
    case $1 in
    *mldsa44*) ssh -Q key 2>/dev/null | grep -qx ssh-mldsa44-ed25519 ;;
    esac
}

# Prepares a program that tells ssh-keygen the passphrase. It must not be an
# argument, because other users of the host could see it. Only processes of this
# account can read the variable from which the program takes it.
prepare_answer() {
    private=$(mktemp -d "$folder/.km-XXXXXX") || exit 5
    trap 'rm -rf "$private"' EXIT
    trap 'exit 5' HUP INT TERM
    # shellcheck disable=SC2016 # The program fills in the variable, not we.
    echo 'printf %s "$KM_PASS"' >"$private/ask" &&
        chmod 700 "$private/ask" || exit 5
}

# Creates the key $1 with the options $2.
generate() {
    file=$folder/$1
    if [ -z "$passphrase" ]; then
        # shellcheck disable=SC2086 # These are several options.
        ssh-keygen -q -N '' -f "$file" $2 </dev/null >&2
        return
    fi
    # Before version 8.4, OpenSSH asks a program only if there seems to be a
    # display.
    # shellcheck disable=SC2086 # These are several options.
    KM_PASS=$passphrase DISPLAY=none:0 \
        SSH_ASKPASS=$private/ask SSH_ASKPASS_REQUIRE=force \
        ssh-keygen -q -f "$file" $2 </dev/null >&2 || return 1
    # Opens only if it has none after all.
    if ssh-keygen -y -P '' -f "$file" </dev/null >/dev/null 2>&1; then
        rm -f "$file" "$file.pub"
        echo 'the key got no passphrase' >&2
        exit 5
    fi
}

# The same, unless a file has the name or OpenSSH here does not know the kind.
make() {
    [ ! -e "$folder/$1" ] &&
        [ ! -e "$folder/$1.pub" ] &&
        is_supported "$2" &&
        generate "$1" "$2"
}

# The name for a key of another kind than wanted, which usually is $1.
other_name() {
    if [ "$names" = exact ]; then
        echo "$name"
    else
        echo "$1"
    fi
}

state=found
if ! search; then
    if [ "$names" = exact ]; then
        if [ -e "$folder/$name" ] || [ -e "$folder/$name.pub" ]; then
            exit 6
        fi
    fi
    if [ "$mode" = find ]; then
        echo keymanager-none
        echo keymanager-end
        exit 0
    fi
    if [ -n "$passphrase" ]; then
        prepare_answer
    fi
    state=created
    make "$name" "$options" ||
        make "$(other_name id_ed25519)" '-t ed25519' ||
        make "$(other_name id_ecdsa)" '-t ecdsa' || exit 5
    search || exit 5
fi

echo keymanager-$state
echo "$found"
cat "$folder/$found.pub" || exit 5
echo
echo keymanager-end
