"""Talk to a local Ollama server, deterministically.

Nothing here reaches the network beyond the local Ollama host. The real client
asks for JSON output at temperature 0 with a fixed seed; the fake client is for
tests and needs no server.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass

DEFAULT_HOST = "http://127.0.0.1:11434"
DEFAULT_MODEL = "qwen3:14b"  # already present on this machine; override with --model


class OllamaError(RuntimeError):
    pass


@dataclass
class OllamaClient:
    model: str = DEFAULT_MODEL
    host: str = DEFAULT_HOST
    # Generous: a multi-hop finding's prompt is longer, and prefill on CPU is
    # slow. A real stall still ends in a fallback (triage retries then uses the
    # heuristic), so a high ceiling only avoids cutting off a working call.
    timeout: int = 360
    num_ctx: int = 8192

    def generate(self, system: str, user: str) -> str:
        """Return the model's raw text for one prompt. Deterministic settings."""
        body = json.dumps({
            "model": self.model,
            "system": system,
            "prompt": user,
            "stream": False,
            "format": "json",          # force syntactically valid JSON
            "think": False,            # qwen3: no <think> block, keep output clean
            "options": {"temperature": 0, "seed": 0, "num_ctx": self.num_ctx},
        }).encode()
        req = urllib.request.Request(
            f"{self.host}/api/generate", data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8", "replace"))
        except urllib.error.URLError as exc:
            raise OllamaError(f"cannot reach Ollama at {self.host}: {exc}") from exc
        except (TimeoutError, OSError) as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from exc
        return payload.get("response", "")

    def digest(self) -> str:
        """A short model fingerprint for the cache key (model digest, else name)."""
        body = json.dumps({"model": self.model}).encode()
        req = urllib.request.Request(
            f"{self.host}/api/show", data=body,
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                info = json.loads(resp.read().decode("utf-8", "replace"))
            d = (info.get("details", {}) or {}).get("digest") or info.get("digest")
            return f"{self.model}@{d[:12]}" if d else self.model
        except Exception:
            return self.model

    def available(self) -> bool:
        try:
            with urllib.request.urlopen(f"{self.host}/api/tags", timeout=5) as resp:
                return resp.status == 200
        except Exception:
            return False


@dataclass
class FakeClient:
    """A stand-in for tests: maps the user prompt to a canned response."""

    responder: object  # callable(system, user) -> str
    model: str = "fake"

    def generate(self, system: str, user: str) -> str:
        return self.responder(system, user)

    def digest(self) -> str:
        return self.model

    def available(self) -> bool:
        return True
