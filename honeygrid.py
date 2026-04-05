import argparse
import socket
import threading
import time
from typing import Dict, Optional, Tuple

import database


SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"

APACHE_DEFAULT_PAGE = """<!DOCTYPE html>
<html>
<head>
  <title>Apache2 Ubuntu Default Page: It works</title>
  <meta charset="utf-8" />
  <style>
    body { font-family: Arial, Helvetica, sans-serif; margin: 40px; color: #111; }
    .box { max-width: 900px; }
    h1 { font-weight: 600; }
    code { background: #f6f6f6; padding: 2px 4px; }
    .muted { color: #555; }
  </style>
</head>
<body>
  <div class="box">
    <h1>Apache2 Ubuntu Default Page</h1>
    <p class="muted">It works! This is the default web page for this server.</p>
    <hr />
    <p>If you see this page, the Apache web server is successfully installed and working.</p>
  </div>
</body>
</html>
"""


def _recv_until(sock: socket.socket, delimiter: bytes, max_bytes: int, timeout_s: float) -> bytes:
    sock.settimeout(timeout_s)
    data = b""
    while delimiter not in data and len(data) < max_bytes:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            break
        if not chunk:
            break
        data += chunk
    return data


def _safe_decode(b: bytes) -> str:
    return b.decode("utf-8", errors="replace")


def handle_ssh_client(
    client: socket.socket,
    addr: Tuple[str, int],
    db_path: str,
    idle_delay_s: float,
) -> None:
    src_ip, src_port = addr
    username: Optional[str] = None
    password: Optional[str] = None

    try:
        client.sendall(SSH_BANNER)

        _ = _recv_until(client, b"\n", max_bytes=1024, timeout_s=2.0)

        client.sendall(b"login as: ")
        u_raw = _recv_until(client, b"\n", max_bytes=128, timeout_s=10.0)
        username = _safe_decode(u_raw).strip().split("\r")[0]

        client.sendall(b"Password: ")
        p_raw = _recv_until(client, b"\n", max_bytes=128, timeout_s=10.0)
        password = _safe_decode(p_raw).strip().split("\r")[0]

        database.log_ssh_attempt(
            db_path,
            src_ip=src_ip,
            src_port=src_port,
            username=username if username else None,
            password=password if password else None,
        )

        client.sendall(b"Permission denied, please try again.\r\n")
        time.sleep(idle_delay_s)

    except Exception:
        try:
            database.log_ssh_attempt(
                db_path,
                src_ip=src_ip,
                src_port=src_port,
                username=username,
                password=password,
            )
        except Exception:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass


def _parse_http_request(raw: bytes) -> Tuple[Optional[str], Optional[str], Dict[str, str], bytes]:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    if not lines:
        return None, None, {}, body

    first = _safe_decode(lines[0]).strip()
    parts = first.split()
    method = parts[0] if len(parts) >= 1 else None
    path = parts[1] if len(parts) >= 2 else None

    headers: Dict[str, str] = {}
    for ln in lines[1:]:
        s = _safe_decode(ln)
        if ":" in s:
            k, v = s.split(":", 1)
            headers[k.strip()] = v.strip()

    return method, path, headers, body


def handle_http_client(client: socket.socket, addr: Tuple[str, int], db_path: str) -> None:
    src_ip, src_port = addr

    try:
        raw = _recv_until(client, b"\r\n\r\n", max_bytes=64 * 1024, timeout_s=5.0)
        method, path, headers, body = _parse_http_request(raw)

        content_length = 0
        try:
            if "Content-Length" in headers:
                content_length = int(headers.get("Content-Length", "0"))
        except Exception:
            content_length = 0

        remaining = max(0, content_length - len(body))
        if remaining > 0:
            client.settimeout(3.0)
            while remaining > 0:
                chunk = client.recv(min(4096, remaining))
                if not chunk:
                    break
                body += chunk
                remaining -= len(chunk)

        headers_str = "\n".join(f"{k}: {v}" for k, v in headers.items()) if headers else None
        body_str = _safe_decode(body) if body else None

        database.log_http_request(
            db_path,
            src_ip=src_ip,
            src_port=src_port,
            method=method,
            path=path,
            headers=headers_str,
            body=body_str,
        )

        payload = APACHE_DEFAULT_PAGE.encode("utf-8")
        resp = (
            "HTTP/1.1 200 OK\r\n"
            "Server: Apache/2.4.52 (Ubuntu)\r\n"
            "Content-Type: text/html; charset=utf-8\r\n"
            f"Content-Length: {len(payload)}\r\n"
            "Connection: close\r\n"
            "\r\n"
        ).encode("utf-8") + payload
        client.sendall(resp)

    except Exception:
        try:
            payload = APACHE_DEFAULT_PAGE.encode("utf-8")
            resp = (
                "HTTP/1.1 200 OK\r\n"
                "Content-Type: text/html; charset=utf-8\r\n"
                f"Content-Length: {len(payload)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode("utf-8") + payload
            client.sendall(resp)
        except Exception:
            pass
    finally:
        try:
            client.close()
        except Exception:
            pass


def _serve_tcp(
    host: str,
    port: int,
    handler,
    db_path: str,
    backlog: int,
    idle_delay_s: float = 0.0,
) -> None:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(backlog)

    while True:
        client, addr = srv.accept()
        t = threading.Thread(
            target=handler,
            args=(client, addr, db_path, idle_delay_s) if handler is handle_ssh_client else (client, addr, db_path),
            daemon=True,
        )
        t.start()


def main() -> int:
    parser = argparse.ArgumentParser(description="HoneyGrid: low-interaction SSH/HTTP honeypot")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--ssh-port", type=int, default=2222)
    parser.add_argument("--http-port", type=int, default=8080)
    parser.add_argument("--db", default="honeygrid.db")
    parser.add_argument("--backlog", type=int, default=128)
    parser.add_argument("--ssh-idle-delay", type=float, default=1.0)
    args = parser.parse_args()

    database.init_db(args.db)

    ssh_thread = threading.Thread(
        target=_serve_tcp,
        args=(args.host, args.ssh_port, handle_ssh_client, args.db, args.backlog, args.ssh_idle_delay),
        daemon=True,
    )
    http_thread = threading.Thread(
        target=_serve_tcp,
        args=(args.host, args.http_port, handle_http_client, args.db, args.backlog, 0.0),
        daemon=True,
    )

    ssh_thread.start()
    http_thread.start()

    try:
        while True:
            time.sleep(1.0)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
