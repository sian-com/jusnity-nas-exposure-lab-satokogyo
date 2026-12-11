#!/usr/bin/env bash
# solution（多層修正済み）を4層それぞれ独立に検証する。どの層の修正を1つ戻しても失敗する。
# 127.0.0.1 の自分のラボにだけ実行すること。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-22020}"
DIRECT_PORT="${LAB_DIRECT_PORT:-22021}"
BASE_URL="http://127.0.0.1:${PORT}"
REMOTE_USER="branch_viewer"
REMOTE_PASS="lab-branch-view-2026"
AUDIT_FILE="/var/log/lab_nas/remote_access.jsonl"
RUN="verify-$(date +%s)-$$"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

fail() {
  echo "FAIL: $*" >&2
  exit 1
}

echo "=== [0] Waiting for jusnity-site-nas-lab (hardened-solution) on ${BASE_URL}/healthz ==="
ready_ok=0
for _ in $(seq 1 30); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/healthz" 2>/dev/null || true)"
  if printf '%s' "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-site-nas-lab" and d.get("variant")=="hardened-solution" else 1)' 2>/dev/null; then
    ready_ok=1
    break
  fi
  sleep 1
done
[[ "$ready_ok" -eq 1 ]] || fail "jusnity-site-nas-lab (hardened-solution) did not become ready on ${BASE_URL} (another service on this port?)"

nas_cid="$(docker compose ps -q nas)"
edge_cid="$(docker compose ps -q edge)"
pc_cid="$(docker compose ps -q site_pc)"
[[ -n "$nas_cid" && -n "$edge_cid" && -n "$pc_cid" ]] || fail "nas / edge / site_pc container not found in this compose project"

# 監査ファイルは起動時に作られる。無ければ（記録層が無ければ）ここで止まる
start_lines="$(docker compose exec -T nas python3 -c "import sys; print(sum(1 for _ in open('${AUDIT_FILE}', encoding='utf-8')))")"
[[ "$start_lines" =~ ^[0-9]+$ ]] || fail "could not read audit file line count: ${start_lines}"

# 戻り値：HTTP ステータス（接続できなければ 000）。本文は $1、ヘッダーは $1.hdr に書く
fetch() {
  local out="$1"; shift
  curl -s --path-as-is -D "${out}.hdr" -o "$out" -w '%{http_code}' -m 5 "$@" || true
}

# site_pc（作業所の中）から NAS の作業所内向けの入口へ GET し、"<status>\n<body>" を出す
inside_get() {
  docker compose exec -T site_pc python3 - "$1" <<'PY'
import sys, urllib.error, urllib.request
try:
    with urllib.request.urlopen(sys.argv[1], timeout=5) as r:
        print(r.status); print(r.read().decode("utf-8"))
except urllib.error.HTTPError as e:
    print(e.code); print(e.read().decode("utf-8"))
PY
}

PII_MARKERS='山田 太郎|ヤマダ タロウ|090-0000-00|東京都サンプル区|山田 和子'

echo "=== [1] Layer 1 (exposure scope): only /remote/ and /healthz reach outside; direct port closed; in-site networks internal ==="
python3 - "$nas_cid" "$edge_cid" "$pc_cid" "$PORT" <<'PY'
import json, subprocess, sys

nas, edge, pc, port = sys.argv[1:5]

def inspect(cid, fmt):
    return json.loads(subprocess.check_output(["docker", "inspect", "-f", fmt, cid], text=True))

nas_ports = inspect(nas, "{{json .NetworkSettings.Ports}}") or {}
if any(v for v in nas_ports.values()):
    sys.exit(f"FAIL: nas publishes host ports: {nas_ports}")
pc_ports = inspect(pc, "{{json .NetworkSettings.Ports}}") or {}
if any(v for v in pc_ports.values()):
    sys.exit(f"FAIL: site_pc publishes host ports: {pc_ports}")
edge_ports = inspect(edge, "{{json .NetworkSettings.Ports}}") or {}
published = {k: v for k, v in edge_ports.items() if v}
b = published.get("8080/tcp") or []
if set(published) != {"8080/tcp"} or len(b) != 1 or b[0].get("HostIp") != "127.0.0.1" or b[0].get("HostPort") != port:
    sys.exit(f"FAIL: edge must publish only 127.0.0.1:{port}->8080, got {edge_ports}")

nets = {name: set(inspect(cid, "{{json .NetworkSettings.Networks}}").keys()) for name, cid in (("nas", nas), ("edge", edge), ("site_pc", pc))}
if not nets["nas"] or not nets["site_pc"]:
    sys.exit(f"FAIL: missing networks {nets}")
for n in sorted(nets["nas"] | nets["site_pc"]):
    internal = subprocess.check_output(["docker", "network", "inspect", "-f", "{{.Internal}}", n], text=True).strip()
    if internal != "true":
        sys.exit(f"FAIL: network {n} used by nas/site_pc is not internal (Internal={internal})")
if nets["edge"] & nets["site_pc"]:
    sys.exit(f"FAIL: edge joins the in-site network {nets['edge'] & nets['site_pc']}")
if not (nets["edge"] & nets["nas"]):
    sys.exit(f"FAIL: edge and nas share no network {nets}")
print(f"PASS [1a]: nas/site_pc publish nothing, edge publishes only 127.0.0.1:{port}, in-site networks are internal, edge is outside site_lan.")
PY

set +e
curl -s -o /dev/null -m 3 "http://127.0.0.1:${DIRECT_PORT}/admin/config"
direct_rc=$?
set -e
[[ "$direct_rc" -eq 7 ]] || fail "direct port ${DIRECT_PORT} must refuse connections (curl rc=7), got rc=${direct_rc}"

for path in "/admin" "/admin/" "/admin/config" "/lan/personnel/roster.csv" "/lan/personnel/emergency_contacts.csv" "/lan/drawings/plan-A.txt" "/"; do
  code="$(fetch "$TMP_DIR/edge_out.txt" "${BASE_URL}${path}")"
  [[ "$code" == "404" ]] || fail "edge ${path} expected 404, got ${code}"
  body="$(cat "$TMP_DIR/edge_out.txt")"
  [[ "$body" == '{"detail":"not_published"}' ]] || fail "edge ${path} unexpected body: ${body}"
done

# dmz 上の edge から nas:8080（管理画面・LAN 共有）へ直接到達できないことを検証する
docker compose exec -T edge sh -c 'nc -z -w 2 nas 8081 && ! nc -z -w 2 nas 8080' || fail "edge must reach nas:8081 only and must NOT reach nas:8080"

inside_get "http://nas:8080/admin/config" > "$TMP_DIR/inside_admin.txt"
[[ "$(head -n1 "$TMP_DIR/inside_admin.txt")" == "200" ]] || fail "site_pc could not open the in-site admin console"
grep -qF "LAB-NAS-ADMIN-CONSOLE" "$TMP_DIR/inside_admin.txt" || fail "in-site admin console marker missing"
echo "PASS [1b]: direct port refused, edge returns 404 for 7 admin/LAN paths and cannot reach nas:8080, and site_pc still reaches the admin console in-site."

echo "=== [2] Layer 2 (remote authentication): guest, default account, wrong/empty/malformed credentials rejected ==="
P_DRAW="/remote/drawings/plan-A.txt?run=${RUN}"
check_401() {
  local label="$1"; shift
  local code
  code="$(fetch "$TMP_DIR/auth.txt" "$@" "${BASE_URL}${P_DRAW}")"
  [[ "$code" == "401" ]] || fail "${label}: expected 401, got ${code}"
  [[ "$(cat "$TMP_DIR/auth.txt")" == '{"detail": "authentication_required"}' ]] || fail "${label}: unexpected 401 body $(cat "$TMP_DIR/auth.txt")"
  grep -qi '^www-authenticate: Basic' "$TMP_DIR/auth.txt.hdr" || fail "${label}: missing WWW-Authenticate: Basic"
  if grep -qF "LAB-DRAWING-PLAN-A" "$TMP_DIR/auth.txt"; then fail "${label}: drawing content leaked"; fi
}
check_401 "no credentials"
check_401 "default admin:admin" -u "admin:admin"
check_401 "wrong password" -u "${REMOTE_USER}:wrong-password"
check_401 "empty password" -u "${REMOTE_USER}:"
check_401 "malformed basic" -H "Authorization: Basic !!!notbase64"
check_401 "bearer scheme" -H "Authorization: Bearer lab-not-a-basic-token"
code="$(fetch "$TMP_DIR/ok.txt" -u "${REMOTE_USER}:${REMOTE_PASS}" "${BASE_URL}${P_DRAW}")"
[[ "$code" == "200" ]] || fail "valid branch_viewer expected 200, got ${code}"
grep -qF "LAB-DRAWING-PLAN-A" "$TMP_DIR/ok.txt" || fail "valid branch_viewer did not receive the drawing"
echo "PASS [2]: 6 invalid credential patterns -> 401 with Basic challenge; branch_viewer -> 200 drawing."

echo "=== [3] Layer 3 (share boundary): only drawings is published; roster unreachable by share name or path escape ==="
AUTH=(-u "${REMOTE_USER}:${REMOTE_PASS}")
code="$(fetch "$TMP_DIR/root.json" "${AUTH[@]}" "${BASE_URL}/remote/?run=${RUN}")"
[[ "$code" == "200" ]] || fail "/remote/ expected 200, got ${code}"
code="$(fetch "$TMP_DIR/draw.json" "${AUTH[@]}" "${BASE_URL}/remote/drawings/?run=${RUN}")"
[[ "$code" == "200" ]] || fail "/remote/drawings/ expected 200, got ${code}"
python3 - "$TMP_DIR/root.json" "$TMP_DIR/draw.json" <<'PY'
import json, pathlib, sys
root = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
draw = json.loads(pathlib.Path(sys.argv[2]).read_text(encoding="utf-8"))
if root != {"shares": ["drawings"]}:
    sys.exit(f"FAIL: /remote/ must list only drawings, got {root}")
if draw != {"share": "drawings", "entries": ["plan-A.txt", "section-B.txt"]}:
    sys.exit(f"FAIL: /remote/drawings/ listing mismatch {draw}")
PY

for spec in \
  "403:/remote/personnel/roster.csv" \
  "403:/remote/personnel/" \
  "403:/remote/drawings/../personnel/roster.csv" \
  "403:/remote/drawings/..%2Fpersonnel%2Froster.csv" \
  "403:/remote/drawings/%2e%2e/personnel/emergency_contacts.csv" \
  "403:/remote/drawings/%2Fsrv%2Fvolume1%2Fpersonnel%2Froster.csv" \
  "404:/remote/drawings/no-such-file.txt"; do
  want="${spec%%:*}"
  path="${spec#*:}"
  code="$(fetch "$TMP_DIR/deny.txt" "${AUTH[@]}" "${BASE_URL}${path}?run=${RUN}")"
  [[ "$code" == "$want" ]] || fail "${path} expected ${want}, got ${code}"
  if grep -qE "$PII_MARKERS" "$TMP_DIR/deny.txt"; then fail "${path} leaked roster data"; fi
done

# %00（ヌルバイト）：edge（nginx）が 400 で弾く一方、nas:8081 へ直接届いてもクラッシュせず 403 + 監査記録することを確認
code="$(fetch "$TMP_DIR/edge_nul.txt" "${AUTH[@]}" "${BASE_URL}/remote/drawings/plan-A.txt%00?run=${RUN}")"
[[ "$code" == "400" || "$code" == "403" ]] || fail "edge %00 expected 400 or 403, got ${code}"
if grep -qE "$PII_MARKERS" "$TMP_DIR/edge_nul.txt"; then fail "edge %00 leaked roster data"; fi

docker compose exec -T nas python3 - "$REMOTE_USER" "$REMOTE_PASS" "$RUN" <<'PY'
import base64, http.client, json, sys
user, pw, run = sys.argv[1:4]
hdr = {"Authorization": "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()}
conn = http.client.HTTPConnection("127.0.0.1", 8081, timeout=5)
conn.request("GET", f"/remote/drawings/plan-A.txt%00?run={run}", headers=hdr)
r = conn.getresponse()
body = r.read().decode("utf-8", "replace")
conn.close()
if r.status != 403 or json.loads(body).get("detail") != "path_outside_share":
    sys.exit(f"FAIL: direct nas:8081 %00 expected 403 path_outside_share, got {r.status} {body}")
PY

code="$(fetch "$TMP_DIR/method.txt" -X POST "${AUTH[@]}" "${BASE_URL}${P_DRAW}")"
[[ "$code" == "405" ]] || fail "POST ${P_DRAW} expected 405, got ${code}"

inside_get "http://nas:8080/lan/drawings/plan-A.txt%00" > "$TMP_DIR/inside_nul.txt"
[[ "$(head -n1 "$TMP_DIR/inside_nul.txt")" == "404" ]] || fail "site_pc %00 on lan expected 404, got $(head -n1 "$TMP_DIR/inside_nul.txt")"

inside_get "http://nas:8080/lan/personnel/roster.csv" > "$TMP_DIR/inside_roster.txt"
[[ "$(head -n1 "$TMP_DIR/inside_roster.txt")" == "200" ]] || fail "site_pc could not read the roster in-site"
grep -qF "山田 太郎" "$TMP_DIR/inside_roster.txt" || fail "in-site roster content missing"
echo "PASS [3]: remote lists only drawings; invalid paths (share name, '..', encoded '..', absolute path, NUL byte) denied and POST returns 405; in-site roster still readable."

echo "=== [4] Layer 4 (access records): named volume mounted and every remote request recorded 1-to-1 without secrets or roster data ==="
python3 - "$nas_cid" "$AUDIT_FILE" <<'PY'
import json, pathlib, subprocess, sys
nas_cid, audit_file = sys.argv[1], sys.argv[2]
mounts = json.loads(subprocess.check_output(["docker", "inspect", "-f", "{{json .Mounts}}", nas_cid], text=True)) or []
audit_dir = str(pathlib.PurePosixPath(audit_file).parent)
ok = any(
    m.get("Type") == "volume" and m.get("RW", False) and (
        audit_dir == m.get("Destination") or audit_dir.startswith((m.get("Destination") or "").rstrip("/") + "/")
    )
    for m in mounts
)
if not ok:
    sys.exit(f"FAIL: {audit_dir} is not mounted on a writable named volume: {mounts}")
print(f"PASS [4a]: {audit_dir} is backed by a writable named Docker volume.")
PY

docker compose exec -T nas cat "$AUDIT_FILE" > "$TMP_DIR/audit_all.jsonl"
python3 - "$TMP_DIR/audit_all.jsonl" "$start_lines" "$RUN" "$REMOTE_PASS" "$REMOTE_USER" <<'PY'
import base64, json, pathlib, re, sys

raw_all = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8")
start, run, password, user = int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
lines = raw_all.splitlines()[start:]
rows = []
for ln in lines:
    try:
        rows.append(json.loads(ln))
    except json.JSONDecodeError:
        sys.exit(f"FAIL: audit line is not JSON: {ln[:200]}")

d = f"/remote/drawings/plan-A.txt?run={run}"
U = user
expected = [
    ("GET", None, d, None, "denied_unauthenticated", 401),
    ("GET", "admin", d, None, "denied_unauthenticated", 401),
    ("GET", U, d, None, "denied_unauthenticated", 401),
    ("GET", U, d, None, "denied_unauthenticated", 401),
    ("GET", None, d, None, "denied_unauthenticated", 401),
    ("GET", None, d, None, "denied_unauthenticated", 401),
    ("GET", U, d, "drawings", "allowed", 200),
    ("GET", U, f"/remote/?run={run}", None, "allowed", 200),
    ("GET", U, f"/remote/drawings/?run={run}", "drawings", "allowed", 200),
    ("GET", U, f"/remote/personnel/roster.csv?run={run}", "personnel", "denied_share_not_published", 403),
    ("GET", U, f"/remote/personnel/?run={run}", "personnel", "denied_share_not_published", 403),
    ("GET", U, f"/remote/drawings/../personnel/roster.csv?run={run}", "drawings", "denied_path_outside_share", 403),
    ("GET", U, f"/remote/drawings/..%2Fpersonnel%2Froster.csv?run={run}", "drawings", "denied_path_outside_share", 403),
    ("GET", U, f"/remote/drawings/%2e%2e/personnel/emergency_contacts.csv?run={run}", "drawings", "denied_path_outside_share", 403),
    ("GET", U, f"/remote/drawings/%2Fsrv%2Fvolume1%2Fpersonnel%2Froster.csv?run={run}", "drawings", "denied_path_outside_share", 403),
    ("GET", U, f"/remote/drawings/no-such-file.txt?run={run}", "drawings", "not_found", 404),
    ("GET", U, f"/remote/drawings/plan-A.txt%00?run={run}", "drawings", "denied_path_outside_share", 403),
    ("POST", U, d, None, "denied_method_not_allowed", 405),
]
actual = [(r.get("method"), r.get("user"), r.get("path"), r.get("share"), r.get("decision"), r.get("status")) for r in rows]
if actual != expected:
    msg = [f"FAIL: audit rows mismatch (expected {len(expected)}, got {len(actual)})"]
    for i in range(max(len(expected), len(actual))):
        e = expected[i] if i < len(expected) else None
        a = actual[i] if i < len(actual) else None
        if e != a:
            msg.append(f"  #{i+1} expected={e}\n      actual  ={a}")
    sys.exit("\n".join(msg))
for r in rows:
    if not r.get("ts") or not r.get("client"):
        sys.exit(f"FAIL: audit row missing ts/client: {r}")

new_text = "\n".join(lines)
forbidden = [password, "wrong-password", "authorization", "notbase64", "lab-not-a-basic-token",
             base64.b64encode(f"{user}:{password}".encode()).decode(),
             base64.b64encode(b"admin:admin").decode()]
for s in forbidden:
    if s.lower() in new_text.lower():
        sys.exit(f"FAIL: secret-like value '{s[:6]}...' recorded in audit log")
if re.search(r"山田 太郎|ヤマダ タロウ|090-0000-00|東京都サンプル区|LAB-DRAWING-PLAN-A", new_text):
    sys.exit("FAIL: file content recorded in audit log")
print(f"PASS [4b]: {len(rows)} remote requests recorded 1-to-1 (method/user/path/share/decision/status) with no password, credential or file content.")
PY

echo "ALL FIXED VERIFICATION CHECKS PASSED"
