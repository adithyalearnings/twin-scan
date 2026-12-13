#!/bin/sh
# Starts the Twin Scan HTTP server.
#
# `docker run` makes this script PID 1, so the server stays in the foreground.
# Agentbox PID 1 is /sbin/init plus envd. v0.1.0's ENTRYPOINT and v0.1.1's
# ENTRYPOINT+CMD, including a template Start Command of /usr/local/bin/twin-scan,
# never listened on 8080. When this script is not PID 1 it backgrounds the
# server, waits until /health answers, and returns. Running it again is a no-op
# once /health is up. Logs go to /tmp/twin-scan.log.
set -eu
PORT="${PORT:-8080}"
LOG="${SCANNER_LOG:-/tmp/twin-scan.log}"
PIDFILE="${SCANNER_PIDFILE:-/tmp/twin-scan.pid}"
BIN=/usr/local/bin/twin-scan

health() {
  curl -fsS "http://127.0.0.1:${PORT}/health" >/dev/null 2>&1
}

if health; then
  exit 0
fi

if [ "$$" -eq 1 ]; then
  exec "$BIN"
fi

if [ -f "$PIDFILE" ]; then
  old=$(cat "$PIDFILE" 2>/dev/null || true)
  if [ -n "${old:-}" ] && kill -0 "$old" 2>/dev/null; then
    i=0
    while [ "$i" -lt 50 ]; do
      if health; then
        exit 0
      fi
      i=$((i + 1))
      sleep 0.1
    done
    exit 0
  fi
fi

: >>"$LOG"
nohup "$BIN" >>"$LOG" 2>&1 &
echo $! >"$PIDFILE"
i=0
while [ "$i" -lt 50 ]; do
  if health; then
    exit 0
  fi
  if ! kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
    echo "twin-scan exited during start; log is $LOG" >&2
    exit 1
  fi
  i=$((i + 1))
  sleep 0.1
done
exit 0
