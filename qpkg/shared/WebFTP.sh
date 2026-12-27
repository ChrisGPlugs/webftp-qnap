#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
CONF=/etc/config/qpkg.conf
QPKG_NAME=WebFTP
QPKG_ROOT=`/sbin/getcfg $QPKG_NAME Install_Path -f $CONF`
PIDFILE=/var/run/webftp.pid
LOG="$QPKG_ROOT/webftp.log"

case "`/bin/uname -m`" in
  x86_64) BIN="$QPKG_ROOT/webftp-x86_64" ;;
  *)      BIN="$QPKG_ROOT/webftp-x86" ;;
esac

running() {
    [ -f "$PIDFILE" ] || return 1
    PID=`/bin/cat "$PIDFILE"`
    [ -n "$PID" ] && /bin/grep -q webftp "/proc/$PID/cmdline" 2>/dev/null
}

case "$1" in
  start)
    ENABLED=`/sbin/getcfg $QPKG_NAME Enable -u -d FALSE -f $CONF`
    if [ "$ENABLED" != "TRUE" ]; then
        echo "$QPKG_NAME is disabled."
        exit 1
    fi
    if running; then
        echo "$QPKG_NAME is already running."
        exit 0
    fi
    /bin/chmod 755 "$BIN"
    # Keep only the log of the latest run.
    ( trap '' HUP; cd "$QPKG_ROOT"; exec "$BIN" -data "$QPKG_ROOT/data" ) </dev/null >"$LOG" 2>&1 &
    echo $! > "$PIDFILE"
    /bin/sleep 2
    if ! running; then
        echo "$QPKG_NAME did not start:"
        /bin/cat "$LOG"
        /bin/rm -f "$PIDFILE"
        exit 1
    fi
    ;;

  stop)
    if running; then
        kill "$PID"
        n=0
        while running && [ $n -lt 10 ]; do /bin/sleep 1; n=`/usr/bin/expr $n + 1`; done
        running && kill -9 "$PID"
    fi
    /bin/rm -f "$PIDFILE"
    ;;

  restart)
    $0 stop
    $0 start
    ;;

  set-password)
    # Optional second way in, for when QTS sign-in does not work.
    printf "New WebFTP app password (10 characters or more): "
    stty -echo 2>/dev/null; read -r PW; stty echo 2>/dev/null; echo
    printf '%s\n' "$PW" | "$BIN" -data "$QPKG_ROOT/data" -set-password
    ;;

  remove) ;;
  *)
    echo "Usage: $0 {start|stop|restart|set-password}"
    exit 1
esac
exit 0
