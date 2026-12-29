"""HTTP server for PhishGuard SaaS with Auth, API Keys, Cloud PostgreSQL/SQLite & Render support."""

from __future__ import annotations

import csv
import io
import json
import os
import re
import time
from collections import defaultdict
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from analyzer import analyze_url
from auth import create_session_token, hash_password, verify_password, verify_session_token
from db import (
    count_user_records,
    create_record,
    create_user,
    delete_record,
    get_backend_name,
    get_user_by_api_key,
    get_user_by_email,
    get_user_by_id,
    init_db,
    list_records,
    update_record,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"
SESSION_COOKIE = "pg_session"
FREE_RECORD_LIMIT = 200
_RATE_BUCKETS: dict[str, list[float]] = defaultdict(list)


def _check_rate_limit(key: str, max_requests: int = 40, window_seconds: int = 60) -> bool:
    now = time.time()
    bucket = [t for t in _RATE_BUCKETS[key] if now - t < window_seconds]
    if len(bucket) >= max_requests:
        _RATE_BUCKETS[key] = bucket
        return False
    bucket.append(now)
    _RATE_BUCKETS[key] = bucket
    return True


def _extract_urls_from_upload(filename: str, content: str) -> list[str]:
    urls: list[str] = []
    lower_name = filename.lower()
    if lower_name.endswith(".csv"):
        reader = csv.reader(io.StringIO(content))
        for row in reader:
            for cell in row:
                val = cell.strip()
                if val and ("." in val or val.lower().startswith(("http://", "https://", "javascript:", "data:"))):
                    if val.lower() not in {"url", "link", "domain", "website"}:
                        urls.append(val)
                        break
    else:
        for line in content.splitlines():
            val = line.strip()
            if val and not val.startswith("#"):
                urls.append(val)
    return urls[:100]


class PhishingDetectorHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, directory=str(STATIC_DIR), **kwargs)

    def _send_json(
        self,
        status: int,
        payload: Any,
        extra_headers: list[tuple[str, str]] | None = None,
    ) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        if extra_headers:
            for k, v in extra_headers:
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > 2_000_000:
            raise ValueError("Invalid or oversized request body.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Expected JSON object.")
        return data

    def _get_current_user(self) -> dict[str, Any] | None:
        api_key = self.headers.get("X-API-Key", "").strip()
        if api_key:
            return get_user_by_api_key(api_key)

        cookie_header = self.headers.get("Cookie", "")
        if cookie_header:
            cookie = SimpleCookie()
            cookie.load(cookie_header)
            if SESSION_COOKIE in cookie:
                uid = verify_session_token(cookie[SESSION_COOKIE].value)
                if uid is not None:
                    return get_user_by_id(uid)
        return None

    def _session_cookie_header(self, token: str, max_age: int = 86400 * 7) -> tuple[str, str]:
        return (
            "Set-Cookie",
            f"{SESSION_COOKIE}={token}; HttpOnly; Path=/; SameSite=Lax; Max-Age={max_age}",
        )

    def _parse_record_id(self, path: str) -> int | None:
        prefix = "/api/records/"
        if not path.startswith(prefix):
            return None
        tail = path[len(prefix):].strip("/")
        if tail.isdigit():
            return int(tail)
        return None

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self._send_json(HTTPStatus.OK, {"status": "ok", "db_backend": get_backend_name()})
            return

        if parsed.path == "/api/auth/me":
            user = self._get_current_user()
            if not user:
                self._send_json(HTTPStatus.OK, {"authenticated": False, "user": None, "db_backend": get_backend_name()})
                return
            used = count_user_records(user["id"])
            self._send_json(
                HTTPStatus.OK,
                {
                    "authenticated": True,
                    "user": user,
                    "usage": {"saved_records": used, "limit": None if user["plan"] == "pro" else FREE_RECORD_LIMIT},
                    "db_backend": get_backend_name(),
                },
            )
            return

        if parsed.path == "/api/records":
            user = self._get_current_user()
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in to view your saved records."})
                return
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            records = list_records(user_id=user["id"], query=q, limit=100)
            self._send_json(HTTPStatus.OK, {"db_backend": get_backend_name(), "records": records})
            return

        if parsed.path == "/":
            self.path = "/index.html"
        else:
            self.path = parsed.path
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        client_ip = self.client_address[0] if self.client_address else "unknown"

        if parsed.path == "/api/auth/register":
            try:
                body = self._read_json_body()
                name = str(body.get("name", "")).strip()
                email = str(body.get("email", "")).strip().lower()
                password = str(body.get("password", ""))

                if len(name) < 2:
                    raise ValueError("Name must be at least 2 characters.")
                if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
                    raise ValueError("Please enter a valid email address.")
                if len(password) < 6:
                    raise ValueError("Password must be at least 6 characters.")
                if get_user_by_email(email):
                    self._send_json(HTTPStatus.CONFLICT, {"error": "An account with this email already exists."})
                    return

                user = create_user(name=name, email=email, password_hash=hash_password(password), plan="free")
                token = create_session_token(user["id"])
                self._send_json(
                    HTTPStatus.CREATED,
                    {"user": user},
                    extra_headers=[self._session_cookie_header(token)],
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Registration failed: {exc}"})
            return

        if parsed.path == "/api/auth/login":
            try:
                body = self._read_json_body()
                email = str(body.get("email", "")).strip().lower()
                password = str(body.get("password", ""))
                user_row = get_user_by_email(email)
                if not user_row or not verify_password(password, user_row["password_hash"]):
                    self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid email or password."})
                    return
                user_row.pop("password_hash", None)
                token = create_session_token(user_row["id"])
                self._send_json(
                    HTTPStatus.OK,
                    {"user": user_row},
                    extra_headers=[self._session_cookie_header(token)],
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Login failed: {exc}"})
            return

        if parsed.path == "/api/auth/logout":
            self._send_json(
                HTTPStatus.OK,
                {"logged_out": True},
                extra_headers=[self._session_cookie_header("", max_age=0)],
            )
            return

        if parsed.path == "/api/analyze":
            user = self._get_current_user()
            limit_key = f"user:{user['id']}" if user else f"ip:{client_ip}"
            if not _check_rate_limit(limit_key, max_requests=60 if user else 20):
                self._send_json(HTTPStatus.TOO_MANY_REQUESTS, {"error": "Rate limit exceeded. Please wait a minute."})
                return

            try:
                body = self._read_json_body()
                url = str(body.get("url", ""))
                live_check = bool(body.get("live_check", False))
                save = bool(body.get("save", True)) and (user is not None)
                note = str(body.get("note", ""))

                result = analyze_url(url, live_check=live_check)
                if save and user is not None:
                    if user["plan"] == "free" and count_user_records(user["id"]) >= FREE_RECORD_LIMIT:
                        result["save_warning"] = f"Free plan limit ({FREE_RECORD_LIMIT} saved records) reached."
                    else:
                        rec = create_record(
                            url=result["url"],
                            score=result["score"],
                            verdict=result["verdict"],
                            risk_level=result["risk_level"],
                            signals=result["signals"],
                            note=note,
                            user_id=user["id"],
                        )
                        result["record_id"] = rec["id"]
                self._send_json(HTTPStatus.OK, result)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Analysis failed: {exc}"})
            return

        if parsed.path == "/api/batch-analyze":
            user = self._get_current_user()
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in to run bulk scans."})
                return
            try:
                body = self._read_json_body()
                urls = body.get("urls", [])
                live_check = bool(body.get("live_check", False))
                save = bool(body.get("save", True))
                if not isinstance(urls, list) or not urls:
                    raise ValueError("Provide a non-empty list of URLs.")
                if len(urls) > 50:
                    raise ValueError("Maximum 50 URLs allowed per batch.")

                results = []
                for item in urls:
                    raw = str(item).strip()
                    if not raw:
                        continue
                    try:
                        res = analyze_url(raw, live_check=live_check)
                        if save:
                            rec = create_record(
                                url=res["url"],
                                score=res["score"],
                                verdict=res["verdict"],
                                risk_level=res["risk_level"],
                                signals=res["signals"],
                                user_id=user["id"],
                            )
                            res["record_id"] = rec["id"]
                        results.append(res)
                    except ValueError as exc:
                        results.append({"url": raw, "error": str(exc), "score": 0, "risk_level": "error"})
                self._send_json(HTTPStatus.OK, {"count": len(results), "results": results})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Batch analysis failed: {exc}"})
            return

        if parsed.path == "/api/upload":
            user = self._get_current_user()
            if not user:
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in to upload files."})
                return
            try:
                body = self._read_json_body()
                filename = str(body.get("filename", "urls.txt"))
                content = str(body.get("content", ""))
                live_check = bool(body.get("live_check", False))
                urls = _extract_urls_from_upload(filename, content)
                if not urls:
                    raise ValueError("No valid URLs found in the uploaded file.")

                saved = []
                for raw in urls:
                    try:
                        res = analyze_url(raw, live_check=live_check)
                        rec = create_record(
                            url=res["url"],
                            score=res["score"],
                            verdict=res["verdict"],
                            risk_level=res["risk_level"],
                            signals=res["signals"],
                            note=f"Uploaded via {filename}",
                            user_id=user["id"],
                        )
                        saved.append(rec)
                    except ValueError:
                        continue
                self._send_json(HTTPStatus.OK, {"uploaded_count": len(saved), "records": saved})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Upload failed: {exc}"})
            return

        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Endpoint not found."})

    def do_PUT(self) -> None:
        user = self._get_current_user()
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in to edit records."})
            return

        parsed = urlparse(self.path)
        record_id = self._parse_record_id(parsed.path)
        if record_id is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Record endpoint not found."})
            return

        try:
            body = self._read_json_body()
            new_url = body.get("url")
            new_note = body.get("note")

            if new_url is not None:
                res = analyze_url(str(new_url), live_check=False)
                updated = update_record(
                    record_id,
                    user["id"],
                    url=res["url"],
                    score=res["score"],
                    verdict=res["verdict"],
                    risk_level=res["risk_level"],
                    signals=res["signals"],
                    note=str(new_note) if new_note is not None else None,
                )
            else:
                updated = update_record(
                    record_id,
                    user["id"],
                    note=str(new_note) if new_note is not None else None,
                )

            if not updated:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Record not found."})
                return
            self._send_json(HTTPStatus.OK, {"record": updated})
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
        except Exception as exc:
            self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Update failed: {exc}"})

    def do_DELETE(self) -> None:
        user = self._get_current_user()
        if not user:
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Please sign in to delete records."})
            return

        parsed = urlparse(self.path)
        record_id = self._parse_record_id(parsed.path)
        if record_id is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Record endpoint not found."})
            return

        deleted = delete_record(record_id, user["id"])
        if not deleted:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Record not found."})
            return
        self._send_json(HTTPStatus.OK, {"deleted": True, "id": record_id})


def main() -> None:
    init_db()
    host = os.environ.get("HOST", "0.0.0.0")
    port = int(os.environ.get("PORT", "8765"))
    server = ThreadingHTTPServer((host, port), PhishingDetectorHandler)
    print(f"Phishing URL Detector ({get_backend_name()}) running at http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
