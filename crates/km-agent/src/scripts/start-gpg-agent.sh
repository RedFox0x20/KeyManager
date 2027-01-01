#!/bin/sh
# Becomes the agent of GnuPG, and hands three open sockets over to it.
#
# $0 is the program. The sockets come as standard input, output and error. The
# agent expects them behind those, and checks that they are meant for this process.

exec 3<&0 4<&1 5<&2 </dev/null >/dev/null 2>&1

# GnuPG 2.5.3 gave the option for this another name, and refuses the old one.
case $("$0" --dump-options) in
*--deprecated-supervised*) mode=--deprecated-supervised ;;
*) mode=--supervised ;;
esac

export LISTEN_PID=$$ LISTEN_FDS=3 LISTEN_FDNAMES=std:extra:ssh
exec "$0" "$mode"
