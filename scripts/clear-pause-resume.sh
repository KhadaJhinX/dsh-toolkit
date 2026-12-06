#!/bin/bash
# Clear dsh-pause-resume residue: pending.json crash plan + continue.json waiting rows.
# Must run detached from the dsh-web process tree:
#   systemd-run --unit=dsh-clear-pr --collect --property=Type=oneshot /bin/bash /opt/dsh/clear-pause-resume.sh
set -u
export PATH=/opt/node/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
PR=/opt/dsh/home/pause-resume
LOG=/opt/dsh/clear-pause-resume.log
exec >>"$LOG" 2>&1
TS=$(date '+%Y%m%d-%H%M%S')
BAK=/opt/dsh/backup-pause-resume-$TS
echo "[$(date '+%F %T')] start"

mkdir -p "$BAK"
cp -a "$PR/pending.json"  "$BAK/pending.json"  2>/dev/null
cp -a "$PR/continue.json" "$BAK/continue.json" 2>/dev/null
cp -a "$PR/journal"       "$BAK/journal"       2>/dev/null
cp -a "$PR/restores"      "$BAK/restores"      2>/dev/null
echo "[$(date '+%F %T')] backup -> $BAK"
ls -la "$BAK"

# 1) stop the service so the in-memory ledger cannot rewrite what we clear
systemctl stop dsh-web.service
sleep 2
echo "[$(date '+%F %T')] stopped; main pid now: $(systemctl show -p MainPID --value dsh-web.service)"

# 2) clear: delete the crash plan (the store's own clearPending semantics)
rm -f "$PR/pending.json"
#    and empty the continue ledger, keeping its schema
printf '{"version":1,"rows":[],"at":%s}' "$(date +%s%3N)" > "$PR/continue.json"
chmod 600 "$PR/continue.json"
ls -la "$PR"

# 3) start again
systemctl start dsh-web.service
ok=0
for i in $(seq 1 45); do
  sleep 2
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 3 http://127.0.0.1:19000/ 2>/dev/null || true)
  case "$code" in
    200|302|401|403) echo "[$(date '+%F %T')] probe $i healthy ($code) pid=$(systemctl show -p MainPID --value dsh-web.service)"; ok=1; break;;
    *) echo "[$(date '+%F %T')] probe $i code=$code";;
  esac
done
if [ "$ok" != "1" ]; then
  echo "[$(date '+%F %T')] RESULT=UNHEALTHY restoring files and restarting"
  cp -a "$BAK/pending.json"  "$PR/pending.json"  2>/dev/null
  cp -a "$BAK/continue.json" "$PR/continue.json" 2>/dev/null
  systemctl restart dsh-web.service
  sleep 10
  echo "[$(date '+%F %T')] RESULT=ROLLED_BACK health=$(curl -s -o /dev/null -w '%{http_code}' -m 5 http://127.0.0.1:19000/)"
  exit 1
fi

sleep 8
echo "--- post-clear state ---"
[ -f "$PR/pending.json" ] && echo "pending.json STILL PRESENT" || echo "pending.json absent (cleared)"
echo -n "continue.json: "; cat "$PR/continue.json"; echo
echo "[$(date '+%F %T')] RESULT=OK"
