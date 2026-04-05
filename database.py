import sqlite3
from typing import Optional


def init_db(db_path: str) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS intrusions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts DATETIME DEFAULT CURRENT_TIMESTAMP,
                src_ip TEXT NOT NULL,
                src_port INTEGER,
                service TEXT NOT NULL,
                username TEXT,
                password TEXT,
                http_method TEXT,
                http_path TEXT,
                http_headers TEXT,
                http_body TEXT
            )
            """
        )
        conn.commit()


def log_ssh_attempt(
    db_path: str,
    *,
    src_ip: str,
    src_port: Optional[int],
    username: Optional[str],
    password: Optional[str],
) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO intrusions (src_ip, src_port, service, username, password)
            VALUES (?, ?, 'ssh', ?, ?)
            """,
            (src_ip, src_port, username, password),
        )
        conn.commit()


def log_http_request(
    db_path: str,
    *,
    src_ip: str,
    src_port: Optional[int],
    method: Optional[str],
    path: Optional[str],
    headers: Optional[str],
    body: Optional[str],
) -> None:
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO intrusions (
                src_ip, src_port, service, http_method, http_path, http_headers, http_body
            )
            VALUES (?, ?, 'http', ?, ?, ?, ?)
            """,
            (src_ip, src_port, method, path, headers, body),
        )
        conn.commit()
