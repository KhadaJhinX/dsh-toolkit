#!/bin/bash
# dsh-safe-restart.sh [backup_dir]
# Purpose: restart dsh-web WITHOUT dying with it, verify health, auto-rollback on failure.
# Must be launched in a transient unit so it survives the service restart:
#   systemd-run --unit=dsh-safe-restart --collect --property=Type=oneshot /bin/bash /opt/dsh/dsh-safe-restart.sh [backup_dir]
set -u
export PATH=/opt/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
BAK="${1:-}"
PROF=/opt/dsh/home/profiles/web
LOG=/opt/dsh/dsh-safe-restart.log
exec >>"$LOG" 2>&1
echo "[$(date '+%F %T')] start (backup=${BAK:-none})"
systemctl restart dsh-web.service
ok=0
for i in $(seq 1 45); do
  sleep 2
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:19000/ 2>/dev/null || true)
  case "$code" in
    200|302|401|403) echo "[$(date '+%F %T')] probe $i healthy ($code)"; ok=1; break;;
    *) echo "[$(date '+%F %T')] probe $i code=$code";;
  esac
done
if [ "$ok" != "1" ]; then
  echo "[$(date '+%F %T')] RESULT=FAILED"
  if [ -n "$BAK" ] && [ -f "$BAK/package.json" ]; then
    echo "rolling back manifests from $BAK"
    cp "$BAK/package.json" "$PROF/package.json"
    cp "$BAK/pnpm-lock.yaml" "$PROF/pnpm-lock.yaml"
    ( cd "$PROF" && HOME=/root /opt/node/bin/pnpm install --no-frozen-lockfile )
    systemctl restart dsh-web.service
    sleep 15
    echo "rollback health: $(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:19000/)"
  fi
  echo "[$(date '+%F %T')] RESULT=ROLLED_BACK"
  exit 1
fi
echo "[$(date '+%F %T')] RESULT=OK (pid $(systemctl show -p MainPID --value dsh-web.service))"
exit 0
