#!/usr/bin/env python3
"""SafePrompt local helper.

Serves safeprompt.html on http://127.0.0.1 and adds AI name/organization/place detection
using local spaCy models. Nothing leaves the machine:

* binds to 127.0.0.1 only and rejects requests whose Host/Origin is not this server
  (blocks other websites and DNS-rebinding tricks from talking to it);
* never logs or stores the text it analyses;
* spaCy models run fully offline once installed.

Without spaCy the page still works (built-in rules only); the helper just reports that.

Usage:
    python safeprompt_server.py              # opens the browser at http://127.0.0.1:8765
    python safeprompt_server.py --port 9000 --no-browser
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import threading
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAGE = HERE / "safeprompt.html"
MAX_BODY = 2 * 1024 * 1024  # 2 MB of prompt text is plenty

# Best model first; the first one that is installed wins.
DEFAULT_MODELS = {
    "ru": ["ru_core_news_lg", "ru_core_news_md", "ru_core_news_sm"],  # Russian + Kyrgyz (Cyrillic) text
    "en": ["en_core_web_lg", "en_core_web_md", "en_core_web_sm"],      # English / Latin-script text
    "xx": ["xx_ent_wiki_sm"],                                          # multilingual fallback
}
LABELS = {"PERSON": "PERSON", "PER": "PERSON", "ORG": "ORG", "GPE": "LOCATION", "LOC": "LOCATION", "FAC": "LOCATION"}
NON_NER = ["tok2vec", "tagger", "parser", "attribute_ruler", "lemmatizer", "morphologizer", "senter", "trainable_lemmatizer"]
CONNECTIVES = re.compile(r"(?:уулу|кызы|uulu|kyzy|kyzi|ulu)$", re.IGNORECASE)
CYR = re.compile(r"[Ѐ-ӿ]")
LAT = re.compile(r"[A-Za-z]")
CSP = ("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; "
       "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class NerEngine:
    """Loads spaCy models in the background and finds PERSON / ORG / LOCATION spans."""

    def __init__(self, prefs: dict[str, list[str]], enabled: bool = True, background: bool = True):
        self.status = "loading" if enabled else "unavailable"
        self.reason = "" if enabled else "disabled with --no-ner"
        self.models: dict[str, tuple[str, object]] = {}
        self._lock = threading.Lock()
        if enabled and background:
            threading.Thread(target=self._load, args=(prefs,), daemon=True).start()
        elif enabled:
            self._load(prefs)

    def _load(self, prefs):
        try:
            import spacy  # noqa: WPS433 (imported lazily so the server starts instantly)
        except ImportError:
            self.status, self.reason = "unavailable", "spaCy is not installed (see README)"
            return
        for lang, names in prefs.items():
            for name in names:
                try:
                    nlp = spacy.load(name, exclude=NON_NER)
                except (OSError, ImportError, ValueError):
                    continue
                if "ner" in nlp.pipe_names:
                    self.models[lang] = (name, nlp)
                    print(f"  loaded {name}", file=sys.stderr, flush=True)
                    break
        if self.models:
            self.status = "ready"
        else:
            self.status = "unavailable"
            self.reason = "no spaCy model installed (python -m spacy download ru_core_news_sm en_core_web_sm)"

    def info(self) -> dict:
        return {"status": self.status, "reason": self.reason, "models": {k: v[0] for k, v in self.models.items()}}

    def _pick(self, script: str):
        order = ["ru", "xx", "en"] if script == "cyr" else ["en", "xx", "ru"]
        for lang in order:
            if lang in self.models:
                return self.models[lang][1]
        return None

    @staticmethod
    def _segments(text: str, max_len: int = 50_000):
        """Split text into runs of lines written mostly in the same script (at most max_len chars each)."""
        segs: list[list] = []
        pos = 0
        for line in text.splitlines(keepends=True):
            c, l = len(CYR.findall(line)), len(LAT.findall(line))
            script = "cyr" if c > l else "lat" if l > c else None
            if segs and (script is None or segs[-1][2] == script) and pos + len(line) - segs[-1][0] <= max_len:
                segs[-1][1] = pos + len(line)
            else:
                segs.append([pos, pos + len(line), script or "lat"])
            pos += len(line)
        return segs

    @staticmethod
    def _plausible(text: str, s: int, e: int, label: str) -> bool:
        """Filter typical small-model mistakes on prompts."""
        span = text[s:e].strip()
        if len(span) < 2:
            return False
        if text[e:e + 3].lstrip(" \t").startswith(":"):   # field labels: "Email:", "Карта Элкарт:"
            return False
        if label == "PERSON":                              # every name word is capitalised ("документтерди даярдайт" is not)
            words = [w for w in span.split() if not CONNECTIVES.match(w)]
            if not words or not all(w[0].isupper() for w in words):
                return False
        return True

    def entities(self, text: str, utf16: bool = True) -> list[dict]:
        found = []
        with self._lock:  # spaCy pipelines are not guaranteed thread-safe
            for start, end, script in self._segments(text):
                nlp = self._pick(script)
                if nlp is None or not text[start:end].strip():
                    continue
                for ent in nlp(text[start:end]).ents:
                    label = LABELS.get(ent.label_)
                    s, e = start + ent.start_char, start + ent.end_char
                    if label and self._plausible(text, s, e, label):
                        found.append((s, e, label))
        # The browser indexes strings in UTF-16 units; convert if the text has astral chars (emoji etc.)
        if utf16 and any(ord(ch) > 0xFFFF for ch in text):
            offs, acc = [], 0
            for ch in text:
                offs.append(acc)
                acc += 2 if ord(ch) > 0xFFFF else 1
            offs.append(acc)
            found = [(offs[s], offs[e], lab) for s, e, lab in found]
        return [{"start": s, "end": e, "label": lab} for s, e, lab in found]


class Handler(BaseHTTPRequestHandler):
    server_version = "SafePrompt"
    sys_version = ""

    def log_message(self, fmt, *args):  # keep the console quiet; never log request bodies
        if self.server.verbose:
            sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    # -- helpers
    def _send(self, code: int, body: bytes, ctype: str):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", CSP)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj):
        self._send(code, json.dumps(obj, ensure_ascii=False).encode(), "application/json; charset=utf-8")

    def _trusted(self) -> bool:
        if self.headers.get("Host", "") not in self.server.allowed_hosts:
            return False
        origin = self.headers.get("Origin")
        return origin is None or origin in self.server.allowed_origins

    # -- routes
    def do_GET(self):
        if not self._trusted():
            return self._json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.html", "/safeprompt.html"):
            try:
                return self._send(HTTPStatus.OK, PAGE.read_bytes(), "text/html; charset=utf-8")
            except OSError:
                return self._json(HTTPStatus.NOT_FOUND, {"error": f"{PAGE.name} not found next to the server script"})
        if path == "/api/health":
            return self._json(HTTPStatus.OK, self.server.ner.info())
        return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})

    def do_POST(self):
        if not self._trusted():
            return self._json(HTTPStatus.FORBIDDEN, {"error": "forbidden"})
        if self.path != "/api/ner":
            return self._json(HTTPStatus.NOT_FOUND, {"error": "not found"})
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self._json(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, {"error": "expected JSON"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = -1
        if length < 0 or length > MAX_BODY:
            return self._json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "body too large"})
        try:
            text = json.loads(self.rfile.read(length) or b"{}").get("text", "")
        except (ValueError, AttributeError):
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "invalid JSON"})
        if not isinstance(text, str):
            return self._json(HTTPStatus.BAD_REQUEST, {"error": "text must be a string"})
        if self.server.ner.status != "ready":
            return self._json(HTTPStatus.SERVICE_UNAVAILABLE, self.server.ner.info())
        return self._json(HTTPStatus.OK, {"entities": self.server.ner.entities(text)})


def main():
    ap = argparse.ArgumentParser(description="SafePrompt local helper (127.0.0.1 only).")
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--no-browser", action="store_true", help="don't open the browser")
    ap.add_argument("--no-ner", action="store_true", help="serve the page without AI name detection")
    ap.add_argument("--ru-model", help="spaCy model for Cyrillic text (default: best installed ru_core_news_*)")
    ap.add_argument("--en-model", help="spaCy model for Latin-script text (default: best installed en_core_web_*)")
    ap.add_argument("--verbose", action="store_true", help="log request lines (never bodies)")
    args = ap.parse_args()

    prefs = dict(DEFAULT_MODELS)
    if args.ru_model:
        prefs["ru"] = [args.ru_model]
    if args.en_model:
        prefs["en"] = [args.en_model]

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    except OSError as exc:
        sys.exit(f"Cannot listen on 127.0.0.1:{args.port} ({exc}). Try --port <other>.")
    httpd.daemon_threads = True
    httpd.verbose = args.verbose
    httpd.allowed_hosts = {f"127.0.0.1:{args.port}", f"localhost:{args.port}"}
    httpd.allowed_origins = {f"http://{h}" for h in httpd.allowed_hosts}
    httpd.ner = NerEngine(prefs, enabled=not args.no_ner)

    url = f"http://127.0.0.1:{args.port}/"
    print(f"SafePrompt running at {url}  (local only; Ctrl+C to stop)", flush=True)
    if not args.no_ner:
        print("Loading name-recognition models in the background…", flush=True)
    if not args.no_browser:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
