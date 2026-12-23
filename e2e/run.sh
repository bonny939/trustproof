#!/usr/bin/env bash
# End-to-end proof that the hosted TrustProof app finds a real authorization
# flaw and produces a working proof of concept. It:
#   1. starts a deliberately vulnerable API (cross-tenant invoice leak),
#   2. starts the hosted app,
#   3. signs up, adds the API as a target, proves ownership via the well-known
#      file, and runs a server-side scan (Model 2),
#   4. shows the finding and runs the generated reproduce.sh to re-exploit it.
# Run from the repo root: bash e2e/run.sh
set -u
cd "$(dirname "$0")/.."
WORK="$(mktemp -d)"; TP=/tmp/trustproof.e2e
echo "building..."; go build -o "$TP" . || exit 2
go build -o "$WORK/vulnapp" ./e2e/vulnapp || exit 2

ADDR=127.0.0.1:9100 TOKEN_FILE="$WORK/wk.txt" "$WORK/vulnapp" & VAPP=$!
TRUSTPROOF_ALLOW_PRIVATE=1 "$TP" serve --addr 127.0.0.1:8096 --data "$WORK/data" >"$WORK/serve.log" 2>&1 & SV=$!
sleep 1.3; J="$WORK/jar"
trap 'kill $VAPP $SV 2>/dev/null' EXIT

curl -s -c "$J" -b "$J" -o /dev/null -d 'email=e2e@test.co&password=longenoughpw' 127.0.0.1:8096/signup
CSRF=$(python3 -c "import json;print(list(json.load(open('$WORK/data/store.json'))['sessions'].values())[0]['csrf'])")
curl -s -c "$J" -b "$J" -L -o "$WORK/t.html" --data-urlencode "csrf=$CSRF" -d 'name=Vuln&base_url=http://127.0.0.1:9100' 127.0.0.1:8096/targets
TID=$(grep -oE 'targets/[a-f0-9]+/verify' "$WORK/t.html" | head -1 | sed -E 's#targets/([a-f0-9]+)/verify#\1#')
TOK=$(python3 -c "import json;print(list(json.load(open('$WORK/data/store.json'))['targets'].values())[0]['verify_token'])")
printf '%s\n' "$TOK" > "$WORK/wk.txt"
curl -s -c "$J" -b "$J" -L -o /dev/null --data-urlencode "csrf=$CSRF" 127.0.0.1:8096/targets/$TID/verify
curl -s -c "$J" -b "$J" -L -o /dev/null --data-urlencode "csrf=$CSRF" --data-urlencode "policy@e2e/policy.yml" 127.0.0.1:8096/targets/$TID/scan

RDIR=$(dirname "$(python3 -c "import json;print(list(json.load(open('$WORK/data/store.json'))['reports'].values())[0]['html_path'])")")
echo; echo "=== Finding ==="
python3 -c "import json;f=json.load(open('$RDIR/evidence.json'))['findings'][0];print(f['severity'].upper(),'-',f['title']);print('attacker/control:',', '.join(f['who']));print('fix:',f['fix'])"
echo; echo "=== Running the generated proof of concept ==="
bash "$RDIR/reproduce.sh"; RC=$?
echo; echo "reproduce.sh exit code: $RC (1 = the bypass still works, as expected for this vulnerable app)"
cp "$RDIR"/report.html "$RDIR"/reproduce.sh "$RDIR"/evidence.json . 2>/dev/null
echo "Artifacts copied to: report.html, reproduce.sh, evidence.json"
