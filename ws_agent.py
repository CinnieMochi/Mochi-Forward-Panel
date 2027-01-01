#!/usr/bin/env python3
"""WebSocket bridge for mochi-agent: one long-lived connection to the node, backed by the local panel HTTP API."""
import asyncio, hashlib, http.client, json, os, socket, sqlite3, urllib.request
import websockets
try:
    import ctypes as _ctypes
    _libc = _ctypes.CDLL(None)
    _libc.prctl.argtypes = [_ctypes.c_int, _ctypes.c_char_p, _ctypes.c_ulong, _ctypes.c_ulong, _ctypes.c_ulong]
    _libc.prctl(15, b"mochi-forward-ws", 0, 0, 0)  # PR_SET_NAME: top/ps comm
except Exception:
    pass
try:
    import setproctitle as _spt
    _spt.setproctitle("mochi-forward-ws")  # full command line title when setproctitle is installed
except Exception:
    pass

PANEL = os.environ.get("NFP_INTERNAL_PANEL", "http://127.0.0.1:8108").rstrip("/")
DB = os.path.join(os.environ.get("PANEL_DATA_DIR", "/var/lib/mochi-forward-panel"), "panel.db")
HOST = os.environ.get("NFP_WS_HOST", "127.0.0.1")
PORT = int(os.environ.get("NFP_WS_PORT", "8109"))
# Local-only internal API transport: gunicorn listens on this Unix socket in
# addition to 127.0.0.1:8108, so the bridge's per-request HTTP calls never
# create loopback TCP TIME_WAIT sockets. Falls back to the TCP loopback URL
# when the socket is absent (old deployment / startup race).
INTERNAL_SOCKET = (os.environ.get("NFP_INTERNAL_SOCKET") or
                   os.path.join(os.path.dirname(os.path.abspath(__file__)), "run", "internal.sock"))


class _UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, socket_path, timeout=15):
        super().__init__("localhost", timeout=timeout)
        self._socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._socket_path)
        except OSError:
            sock.close()
            raise
        self.sock = sock


def _call_unix(socket_path, path, token, data=None, method="POST"):
    body = json.dumps(data).encode() if data is not None else None
    headers = {"X-Node-Token": token, "Connection": "close"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    conn = _UnixHTTPConnection(socket_path, timeout=15)
    try:
        conn.request(method, path, body=body, headers=headers)
        resp = conn.getresponse()
        raw = resp.read().decode()
        if resp.status >= 400:
            raise RuntimeError("panel internal API HTTP %s" % resp.status)
        return json.loads(raw) if raw else {}
    finally:
        conn.close()


def _call_tcp(path, token, data=None, method="POST"):
    body = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(PANEL + path, data=body, headers={"X-Node-Token": token, "Content-Type": "application/json"}, method=method)
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read().decode()
        return json.loads(raw) if raw else {}


def _call(path, token, data=None, method="POST"):
    if INTERNAL_SOCKET and os.path.exists(INTERNAL_SOCKET):
        try:
            return _call_unix(INTERNAL_SOCKET, path, token, data, method)
        except RuntimeError:
            raise
        except (OSError, http.client.HTTPException):
            pass
    return _call_tcp(path, token, data, method)


def _authorized(token):
    h = hashlib.sha256(token.encode()).hexdigest()
    con = sqlite3.connect(DB, timeout=5)
    try:
        row = con.execute("SELECT token_expires_at FROM nodes WHERE token_hash = ?", (h,)).fetchone()
        if row is None:
            return False
        exp = row[0] if not isinstance(row, dict) else row.get("token_expires_at")
        if exp:
            try:
                from datetime import datetime, timezone
                if datetime.strptime(str(exp), "%Y-%m-%d %H:%M:%S UTC").replace(tzinfo=timezone.utc) <= datetime.now(timezone.utc):
                    return False
            except Exception:
                pass
        return True
    except Exception:
        return False
    finally:
        con.close()


async def handler(ws):
    token = ""
    try:
        auth = (ws.request.headers.get("Authorization") or "").strip()
    except Exception:
        auth = ""
    if auth.lower().startswith("bearer "):
        token = auth[7:].strip()
    if not token or not _authorized(token):
        await ws.close(code=4401, reason="unauthorized")
        return
    loop = asyncio.get_running_loop()
    last_sha = ""
    last_update_key = ""
    async def pump():
        nonlocal last_sha, last_update_key
        while True:
            try:
                payload = await loop.run_in_executor(None, lambda: _call("/api/agent/rules", token, None, "GET"))
                sha = payload.get("nft_sha256") or ""
                if sha != last_sha:
                    last_sha = sha
                    await ws.send(json.dumps({"type": "rules", "nft": payload.get("nft", ""), "nft_sha256": sha, "rules": payload.get("rules", []), "nft_error": payload.get("nft_error", "")}))
                upd = payload.get("agent_update")
                upd_key = json.dumps(upd, sort_keys=True, ensure_ascii=False) if upd else ""
                if not upd_key:
                    last_update_key = ""
                elif upd_key != last_update_key:
                    await ws.send(json.dumps({"type": "agent_update", "data": upd}))
                    last_update_key = upd_key
            except Exception:
                pass
            await asyncio.sleep(0.5)
    pump_task = asyncio.create_task(pump())
    try:
        async for raw in ws:
            try:
                msg = json.loads(raw)
            except Exception:
                continue
            kind = msg.get("type")
            data = msg.get("data") or {}
            try:
                if kind == "report":
                    await loop.run_in_executor(None, lambda: _call("/api/agent/report", token, data, "POST"))
                elif kind == "heartbeat":
                    await loop.run_in_executor(None, lambda: _call("/api/agent/heartbeat", token, data, "POST"))
            except Exception:
                pass
    except Exception:
        pass
    finally:
        pump_task.cancel()


async def main():
    async with websockets.serve(handler, HOST, PORT, ping_interval=10, ping_timeout=10, max_size=2 ** 22):
        print("mochi-ws listening ws://%s:%s" % (HOST, PORT), flush=True)
        await asyncio.Future()


if __name__ == "__main__":
    asyncio.run(main())
