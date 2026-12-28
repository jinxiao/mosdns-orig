#!/bin/sh
set -eu
case "$0" in
    */systemctl) cd "${0%/*}" ;;
    *) exit 2 ;;
esac
echo "$*" >> systemctl.log
if [ -f "fail-$1" ]; then
    mv "fail-$1" "failed-$1"
    exit 1
fi
if [ "$1" = show ]; then
    if [ "$2" = --property=UnitPath ]; then
        echo "$PWD $PWD/vendor-units"
        exit 0
    fi
    if [ -f mosdns.service ] || [ -f vendor ]; then
        echo LoadState=loaded
        if [ -f failed ]; then echo ActiveState=failed; else echo ActiveState=active; fi
        echo FragmentPath=/usr/lib/systemd/system/mosdns.service
    else
        echo LoadState=not-found
        echo FragmentPath=
    fi
    if [ -f dropin ]; then echo DropInPaths=/tmp/override.conf; else echo DropInPaths=; fi
fi
