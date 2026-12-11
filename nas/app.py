#!/usr/bin/env python3
"""教材用の「作業所 NAS」（標準ライブラリのみ）。

- 8080 番（lan ゾーン）：作業所の中で使う想定の入口。管理画面 /admin/ と LAN 共有 /lan/<共有名>/ を提供する。
- 8081 番（remote ゾーン）：別の作業所から資料を見るための遠隔共有 /remote/<共有名>/ を提供する。

main ブランチは「他の作業所から資料を見たい」という要件に、NAS 全体を外へ開く設定で応えた状態を再現する。
"""
import base64
import binascii
import hmac
import json
import os
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SERVICE = "jusnity-site-nas-lab"
VARIANT = "vulnerable-main"
VOLUME = "/srv/volume1"
CONFIG_PATH = os.environ.get("LAB_NAS_CONFIG", "/etc/lab_nas/remote_access.json")
ADMIN_MARKER = "LAB-NAS-ADMIN-CONSOLE"
DEFAULT_ADMIN = ("admin", "admin")  # 出荷時の初期アカウント（教材用）


def load_config() -> dict:
    with open(CONFIG_PATH, encoding="utf-8") as f:
        return json.load(f)


CONFIG = load_config()


def accounts() -> dict:
    acc = {}
    if CONFIG.get("keep_default_admin", True):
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


class Handler(BaseHTTPRequestHandler):
    server_version = "lab-nas"
    sys_version = ""

    # main：遠隔アクセスを含め、誰が何を取りに来たかを一切記録しない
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
        self.wfile.write(body)

    def send_text(self, status: int, text: str, ctype: str = "text/plain; charset=utf-8"):
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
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
            base = os.path.realpath(os.path.join(VOLUME, share))
            target = os.path.realpath(os.path.join(base, urllib.parse.unquote(rest)))
            if not share or not os.path.isdir(base) or (target != base and not target.startswith(base + os.sep)):
                return self.send_json(404, {"detail": "not_found"})
            return self.serve_path(share, target)
        return self.send_json(404, {"detail": "not_found"})

    # ---- 作業所の外から（remote ゾーン） ----
    def handle_remote(self, path: str):
        if not CONFIG.get("remote_access_enabled", False) or not (path == "/remote" or path.startswith("/remote/")):
            return self.send_json(404, {"detail": "not_found"})

        user, password = parse_basic(self.headers.get("Authorization", ""))
        acc = accounts()
        authed = user is not None and user in acc and hmac.compare_digest(acc[user], password or "")
        if CONFIG.get("require_auth", False) and not authed:
            return self.send_json(401, {"detail": "authentication_required"}, {"WWW-Authenticate": 'Basic realm="lab-nas-remote"'})

        shares = CONFIG.get("remote_shares", [])
        rel = path[len("/remote"):].lstrip("/")
        if not rel:
            if shares == "*":
                listed = sorted(d for d in os.listdir(VOLUME) if os.path.isdir(os.path.join(VOLUME, d)))
            else:
                listed = sorted(s for s in shares if os.path.isdir(os.path.join(VOLUME, s)))
            return self.send_json(200, {"shares": listed})

        share, _, rest = rel.partition("/")
        if shares != "*" and share not in shares:
            return self.send_json(403, {"detail": "share_not_published"})
        # 共有名とパスをそのまま連結しているので、".." や絶対パスで共有の外へ出られる
        target = os.path.join(VOLUME, share, urllib.parse.unquote(rest))
        return self.serve_path(share, target)


def serve(port: int, zone: str) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    srv.zone = zone
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main() -> int:
    serve(8080, "lan")
    serve(8081, "remote")
    print(f"{SERVICE} ({VARIANT}) listening on 8080(lan) / 8081(remote)", flush=True)
    threading.Event().wait()
    return 0


if __name__ == "__main__":
    sys.exit(main())
