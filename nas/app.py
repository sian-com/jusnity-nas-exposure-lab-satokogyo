#!/usr/bin/env python3
"""教材用の「作業所 NAS」（標準ライブラリのみ）。

- 8080 番（lan ゾーン）：作業所の中で使う想定の入口。管理画面 /admin/ と LAN 共有 /lan/<共有名>/ を提供する。
- 8081 番（remote ゾーン）：別の作業所から資料を見るための遠隔共有 /remote/<共有名>/ を提供する。

solution ブランチ：遠隔共有は認証必須・公開共有の許可リスト・共有の外への移動の拒否・許可/拒否の記録を行う。
作業所の外からの入口の絞り込み（直通ポート閉鎖・ネットワーク分離・エッジの転送範囲）は docker-compose.yml と edge/nginx.conf で行う。
"""
import base64
import binascii
import datetime
import hmac
import json
import os
import re
import socket
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "jusnity-site-nas-lab"
VARIANT = "hardened-solution"
VOLUME = "/srv/volume1"
CONFIG_PATH = os.environ.get("LAB_NAS_CONFIG", "/etc/lab_nas/remote_access.json")
ADMIN_MARKER = "LAB-NAS-ADMIN-CONSOLE"
DEFAULT_ADMIN = ("admin", "admin")  # 出荷時の初期アカウント（教材用）。solution では設定で無効化する
AUDIT_PATH = os.environ.get("LAB_AUDIT_LOG", "/var/log/lab_nas/remote_access.jsonl")
_AUDIT_LOCK = threading.Lock()
_SAFE_USER = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")


def load_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


CONFIG = load_config()


def accounts() -> dict:
    acc = {}
    if CONFIG.get("keep_default_admin", False):
        acc[DEFAULT_ADMIN[0]] = DEFAULT_ADMIN[1]
    user = os.environ.get("LAB_REMOTE_USER", "")
    password = os.environ.get("LAB_REMOTE_PASSWORD", "")
    if user and password:
        acc[user] = password
    return acc


def parse_basic(header: str):
    """Authorization: Basic を (user, password) に分解する。形式不正は (None, None)。"""
    if not header or not header.startswith("Basic "):
        return None, None
    try:
        raw = base64.b64decode(header[6:].strip(), validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None, None
    if ":" not in raw:
        return None, None
    user, _, password = raw.partition(":")
    return user, password


def claimed_user(header: str):
    """記録用の利用者名（パスワードは返さない）。記録に向かない文字列は "<invalid>" にする。"""
    user, _ = parse_basic(header)
    if user is None:
        return None
    return user if _SAFE_USER.match(user) else "<invalid>"


def audit(entry: dict) -> None:
    """遠隔アクセスの許可・拒否を JSON Lines で追記する。パスワード・Authorization・本文は書かない。"""
    entry = {"ts": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"), **entry}
    line = json.dumps(entry, ensure_ascii=False) + "\n"
    with _AUDIT_LOCK:
        with open(AUDIT_PATH, "a", encoding="utf-8") as f:
            f.write(line)


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-nas"
    sys_version = ""

    # 標準の stderr アクセスログは使わない（遠隔アクセスは audit() で JSON Lines に記録する）
    def log_message(self, fmt, *args):
        return

    def send_json(self, status: int, obj, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def send_text(self, status: int, text: str, ctype: str = "text/plain; charset=utf-8"):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def serve_path(self, share: str, target: str):
        if os.path.isdir(target):
            entries = sorted(os.listdir(target))
            return self.send_json(200, {"share": share, "entries": entries})
        if os.path.isfile(target):
            with open(target, encoding="utf-8") as f:
                return self.send_text(200, f.read())
        return self.send_json(404, {"detail": "not_found"})

    def do_GET(self):
        path = urllib.parse.urlsplit(self.path).path
        zone = self.server.zone
        if path == "/healthz":
            return self.send_json(200, {"service": SERVICE, "variant": VARIANT, "zone": zone})
        if zone == "lan":
            return self.handle_lan(path)
        return self.handle_remote(path)

    def handle_unsupported_method(self):
        path = urllib.parse.urlsplit(self.path).path
        if self.server.zone == "remote" and (path == "/remote" or path.startswith("/remote/")):
            header = self.headers.get("Authorization", "")
            audit({
                "client": self.headers.get("X-Forwarded-For") or self.client_address[0],
                "user": claimed_user(header),
                "method": self.command[:16],
                "path": self.path[:512],
                "share": None,
                "decision": "denied_method_not_allowed",
                "status": 405,
            })
        return self.send_json(405, {"detail": "method_not_allowed"}, {"Allow": "GET"})

    do_HEAD = do_POST = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = handle_unsupported_method

    # ---- 作業所の中（lan ゾーン） ----
    def handle_lan(self, path: str):
        if path in ("/admin", "/admin/"):
            html = (
                "<!doctype html><meta charset='utf-8'><title>lab nas admin</title>"
                f"<h1>{ADMIN_MARKER}</h1>"
                f"<pre>{json.dumps(CONFIG, ensure_ascii=False, indent=2)}</pre>"
                f"<p>accounts: {', '.join(sorted(accounts()))}</p>"
            )
            return self.send_text(200, html, "text/html; charset=utf-8")
        if path == "/admin/config":
            return self.send_json(200, {"marker": ADMIN_MARKER, "remote_access": CONFIG, "accounts": sorted(accounts())})
        if path.startswith("/lan/"):
            share, _, rest = path[len("/lan/"):].partition("/")
            decoded = urllib.parse.unquote(rest)
            if not share or "\x00" in share or "\x00" in decoded:
                return self.send_json(404, {"detail": "not_found"})
            base = os.path.realpath(os.path.join(VOLUME, share))
            target = os.path.realpath(os.path.join(base, decoded))
            if not os.path.isdir(base) or (target != base and not target.startswith(base + os.sep)):
                return self.send_json(404, {"detail": "not_found"})
            return self.serve_path(share, target)
        return self.send_json(404, {"detail": "not_found"})

    # ---- 作業所の外から（remote ゾーン） ----
    def handle_remote(self, path: str):
        if not CONFIG.get("remote_access_enabled", False) or not (path == "/remote" or path.startswith("/remote/")):
            return self.send_json(404, {"detail": "not_found"})

        header = self.headers.get("Authorization", "")
        record = {
            "client": self.headers.get("X-Forwarded-For") or self.client_address[0],
            "user": claimed_user(header),
            "method": self.command,
            "path": self.path[:512],
            "share": None,
        }

        def finish(status: int, decision: str, obj, headers=None):
            audit({**record, "decision": decision, "status": status})
            return self.send_json(status, obj, headers)

        user, password = parse_basic(header)
        acc = accounts()
        authed = user is not None and user in acc and hmac.compare_digest(acc[user].encode("utf-8"), (password or "").encode("utf-8"))
        if CONFIG.get("require_auth", True) and not authed:
            return finish(401, "denied_unauthenticated", {"detail": "authentication_required"},
                          {"WWW-Authenticate": 'Basic realm="lab-nas-remote"'})

        shares = CONFIG.get("remote_shares", [])
        if not isinstance(shares, list):
            shares = []  # "*" など許可リストでない設定は公開なしとして扱う
        rel = path[len("/remote"):].lstrip("/")
        if not rel:
            listed = sorted(s for s in shares if os.path.isdir(os.path.join(VOLUME, s)))
            return finish(200, "allowed", {"shares": listed})

        share, _, rest = rel.partition("/")
        record["share"] = share[:64]
        if share not in shares:
            return finish(403, "denied_share_not_published", {"detail": "share_not_published"})

        decoded = urllib.parse.unquote(rest)
        norm = decoded.replace("\\", "/")
        if "\x00" in decoded or ".." in norm.split("/") or norm.startswith("/"):
            return finish(403, "denied_path_outside_share", {"detail": "path_outside_share"})
        base = os.path.realpath(os.path.join(VOLUME, share))
        target = os.path.realpath(os.path.join(base, decoded))
        if target != base and not target.startswith(base + os.sep):
            return finish(403, "denied_path_outside_share", {"detail": "path_outside_share"})

        if os.path.isdir(target):
            audit({**record, "decision": "allowed", "status": 200})
            return self.send_json(200, {"share": share, "entries": sorted(os.listdir(target))})
        if os.path.isfile(target):
            audit({**record, "decision": "allowed", "status": 200})
            with open(target, encoding="utf-8") as f:
                return self.send_text(200, f.read())
        return finish(404, "not_found", {"detail": "not_found"})


def resolve_bind_host(spec: str) -> str:
    if not spec or spec in ("0.0.0.0", "127.0.0.1"):
        return spec or "0.0.0.0"
    last_err = None
    for _ in range(20):
        try:
            return socket.gethostbyname(spec)
        except OSError as e:
            last_err = e
            time.sleep(0.25)
    raise RuntimeError(f"failed to resolve bind host {spec!r}: {last_err}")


def serve(host: str, port: int, zone: str) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((host, port), Handler)
    srv.zone = zone
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    # 記録先が書けないまま遠隔共有を開かない（起動時に作成・確認する）
    with open(AUDIT_PATH, "a", encoding="utf-8"):
        pass
    lan_host = resolve_bind_host(os.environ.get("LAB_LAN_BIND_HOST", "0.0.0.0"))
    remote_host = resolve_bind_host(os.environ.get("LAB_REMOTE_BIND_HOST", "0.0.0.0"))
    serve(lan_host, 8080, "lan")
    serve(remote_host, 8081, "remote")
    if remote_host not in ("0.0.0.0", "127.0.0.1"):
        serve("127.0.0.1", 8081, "remote")
    print(f"{SERVICE} ({VARIANT}) listening on {lan_host}:8080(lan) / {remote_host}:8081(remote)", flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
