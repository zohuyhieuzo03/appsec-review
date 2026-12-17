"""Minimal client for the Fireworks (Nexus) OpenAI-compatible chat completions API.

Standard library only, so the tool runs in any CI image with Python 3.9+.
The default model is `auto`: Nexus picks the model per request, and the response
`model` field tells us which one actually served it.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

DEFAULT_BASE_URL = "https://api.fireworks.ai/inference/v1"
DEFAULT_MODEL = "auto"
USER_AGENT = "appsec-review/0.1"


class LLMError(RuntimeError):
    pass


@dataclass
class CallStats:
    served_model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    seconds: float = 0.0
    label: str = ""


@dataclass
class Usage:
    calls: List[CallStats] = field(default_factory=list)

    @property
    def prompt_tokens(self) -> int:
        return sum(c.prompt_tokens for c in self.calls)

    @property
    def completion_tokens(self) -> int:
        return sum(c.completion_tokens for c in self.calls)

    def models(self) -> Dict[str, int]:
        out: Dict[str, int] = {}
        for c in self.calls:
            out[c.served_model] = out.get(c.served_model, 0) + 1
        return out


class FireworksClient:
    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        model: Optional[str] = None,
        timeout: float = 240.0,
        max_retries: int = 3,
    ) -> None:
        self.api_key = api_key or os.environ.get("FIREWORKS_API_KEY", "")
        if not self.api_key:
            raise LLMError(
                "FIREWORKS_API_KEY is not set. Create a key at https://fireworks.ai "
                "and export it (it is read from the environment only)."
            )
        self.base_url = (base_url or os.environ.get("FIREWORKS_BASE_URL") or DEFAULT_BASE_URL).rstrip("/")
        self.model = model or os.environ.get("APPSEC_REVIEW_MODEL") or DEFAULT_MODEL
        self.timeout = timeout
        self.max_retries = max_retries
        self._json_mode_ok = True

    def _post(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
            },
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def chat(
        self,
        messages: List[Dict[str, str]],
        *,
        temperature: float = 0.1,
        max_tokens: int = 4096,
        json_mode: bool = True,
        label: str = "",
    ) -> "tuple[str, CallStats]":
        payload: Dict[str, Any] = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if json_mode and self._json_mode_ok:
            payload["response_format"] = {"type": "json_object"}

        delay = 2.0
        for attempt in range(self.max_retries + 1):
            start = time.time()
            try:
                data = self._post(payload)
                break
            except urllib.error.HTTPError as e:
                body = e.read().decode("utf-8", "replace")[:500]
                # Some routed models reject response_format: retry once without it.
                if e.code == 400 and "response_format" in payload:
                    payload.pop("response_format")
                    self._json_mode_ok = False
                    continue
                if e.code in (429, 500, 502, 503, 504) and attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                if e.code in (401, 403):
                    raise LLMError(f"Fireworks rejected the API key (HTTP {e.code}).") from None
                raise LLMError(f"Fireworks API error HTTP {e.code}: {body}") from None
            except (urllib.error.URLError, TimeoutError) as e:
                if attempt < self.max_retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise LLMError(f"Could not reach Fireworks: {e}") from None
        else:  # pragma: no cover
            raise LLMError("Fireworks request failed after retries")

        try:
            content = data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError, TypeError):
            raise LLMError(f"Unexpected response shape: {str(data)[:300]}") from None
        usage = data.get("usage") or {}
        stats = CallStats(
            served_model=str(data.get("model") or self.model),
            prompt_tokens=int(usage.get("prompt_tokens") or 0),
            completion_tokens=int(usage.get("completion_tokens") or 0),
            seconds=round(time.time() - start, 2),
            label=label,
        )
        return content, stats


def extract_json(text: str) -> Dict[str, Any]:
    """Parse a JSON object from model output, tolerating code fences and chatter."""
    t = text.strip()
    # Drop reasoning blocks some open models emit.
    if "</think>" in t:
        t = t.split("</think>", 1)[1].strip()
    if t.startswith("```"):
        t = t.strip("`")
        if t.lower().startswith("json"):
            t = t[4:]
    try:
        obj = json.loads(t)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    start = t.find("{")
    while start != -1:
        depth, in_str, esc = 0, False, False
        for i in range(start, len(t)):
            ch = t[i]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
            elif ch == '"':
                in_str = True
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    try:
                        obj = json.loads(t[start : i + 1])
                        if isinstance(obj, dict):
                            return obj
                    except json.JSONDecodeError:
                        break
        start = t.find("{", start + 1)
    raise LLMError("Model did not return valid JSON")
