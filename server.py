"""HTTP server for PhishGuard with Cloud PostgreSQL / SQLite CRUD & Render support."""

from __future__ import annotations

import csv
import io
import json
import os
from http import HTTPStatus
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from analyzer import analyze_url
from db import (
    create_record,
    delete_record,
    get_backend_name,
    init_db,
    list_records,
    update_record,
)

STATIC_DIR = Path(__file__).resolve().parent / "static"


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

    def _send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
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

        if parsed.path == "/api/records":
            qs = parse_qs(parsed.query)
            q = qs.get("q", [""])[0]
            records = list_records(query=q, limit=100)
            self._send_json(HTTPStatus.OK, {"db_backend": get_backend_name(), "records": records})
            return

        if parsed.path == "/":
            self.path = "/index.html"
        else:
            self.path = parsed.path
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)

        if parsed.path == "/api/analyze":
            try:
                body = self._read_json_body()
                url = str(body.get("url", ""))
                live_check = bool(body.get("live_check", False))
                save = bool(body.get("save", True))
                note = str(body.get("note", ""))

                result = analyze_url(url, live_check=live_check)
                if save:
                    rec = create_record(
                        url=result["url"],
                        score=result["score"],
                        verdict=result["verdict"],
                        risk_level=result["risk_level"],
                        signals=result["signals"],
                        note=note,
                    )
                    result["record_id"] = rec["id"]
                self._send_json(HTTPStatus.OK, result)
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            except Exception as exc:
                self._send_json(HTTPStatus.INTERNAL_SERVER_ERROR, {"error": f"Analysis failed: {exc}"})
            return

        if parsed.path == "/api/batch-analyze":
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
        parsed = urlparse(self.path)
        record_id = self._parse_record_id(parsed.path)
        if record_id is None:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Record endpoint not found."})
            return

        deleted = delete_record(record_id)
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
