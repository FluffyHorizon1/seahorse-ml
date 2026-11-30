"""Model adapters: one interface for the prompt-based triage baseline and the fine-tuned model.

Each adapter maps an eval record -> Prediction(label, techniques). `techniques` are the RAW IDs the model emitted
(before seahorse-ml's validate/replace step) so ATT&CK validity measures the model, not the post-processor.

Live adapters are config-driven (endpoint from env) and are locked: they refuse to run unless the config sets
allow_live: true AND the environment has TRITON_EVAL_ALLOW_LIVE=1. Tests never set either.
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import re
from abc import ABC, abstractmethod
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

from .util import redact, sha256_text

LIVE_ENV = "TRITON_EVAL_ALLOW_LIVE"
_MODEFILE_EXPORT = re.compile(r"(?m)^\s*(FROM|PARAMETER|TEMPLATE|SYSTEM|LICENSE|MESSAGE)\b")


def read_prompt_file(path: str | Path) -> tuple[str, str, str]:
    """Return (text sent as the system prompt, sha256 of that text, sha256 of the file bytes).

    A full Modelfile export (FROM / PARAMETER / SYSTEM lines) is rejected. Pass the prompt text only.
    """
    raw = Path(path).read_bytes()
    file_sha = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8")
    if _MODEFILE_EXPORT.search(text):
        raise LiveCallsDisabled(
            "TRITON_SYSTEM_PROMPT_FILE looks like a Modelfile export (FROM, PARAMETER, or SYSTEM lines). "
            "Pass the system prompt text only, not the output of a Modelfile dump."
        )
    sent = text.strip()
    if not sent:
        raise LiveCallsDisabled("TRITON_SYSTEM_PROMPT_FILE is empty.")
    return sent, hashlib.sha256(sent.encode("utf-8")).hexdigest(), file_sha


class LiveCallsDisabled(RuntimeError):
    pass


@dataclass
class Prediction:
    """RAW model output. Guardrails are applied later and identically for every system (see guardrails.py)."""

    alert_id: str
    label: str | None  # None = no usable output (error / schema failure)
    techniques: list[str] = field(default_factory=list)
    ok: bool = True
    error: str | None = None
    latency_s: float | None = None
    confidence: float | None = None  # model's confidence in `label`, if it gives one
    severity: str | None = None
    evidence: list[str] = field(default_factory=list)
    next_steps: list[str] = field(default_factory=list)

    @property
    def escalate_score(self) -> float | None:
        """P(escalate) from verdict + confidence; None when the model gave no confidence."""
        if self.label is None or self.confidence is None:
            return None
        c = min(1.0, max(0.0, float(self.confidence)))
        return c if self.label != "benign" else 1.0 - c

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def as_triage_output(self) -> dict[str, Any]:
        return {
            "verdict": self.label,
            "severity": self.severity or "low",
            "confidence": self.confidence or 0.0,
            "attack_techniques": list(self.techniques),
            "summary": "",
            "evidence": list(self.evidence),
            "next_steps": list(self.next_steps),
        }


class Adapter(ABC):
    name: str = "adapter"

    @abstractmethod
    def predict(self, record: dict[str, Any]) -> Prediction: ...

    def predict_all(self, records: list[dict[str, Any]]) -> list[Prediction]:
        return [self.predict(r) for r in records]

    def describe(self) -> dict[str, Any]:
        return {"type": type(self).__name__, "name": self.name}


class MockAdapter(Adapter):
    """Deterministic fake model.

    mode "fixed":  predictions = {alert_id: {"label": ..., "techniques": [...]}}, default for unknown ids.
    mode "oracle_noise": starts from the gold label and corrupts it with seeded, per-alert randomness:
        label_error_rate (to a uniformly chosen other class), failure_rate (no output),
        technique_drop_rate, invalid_id_rate (adds e.g. T9999), malformed_id_rate (adds 'Valid Accounts'),
        revoked_ids (pool to draw an extra revoked ID from with revoked_id_rate), extra_ids (pool for wrong IDs),
        emit_scores (bool): add a confidence (higher when the label is right), so PR-AUC can be exercised,
        candidate_bonus: with use_attack_candidates, scale technique_drop_rate by (1 - bonus) (ablation stand-in).
    """

    def __init__(
        self,
        name: str,
        classes: list[str],
        seed: int = 0,
        mode: str = "oracle_noise",
        use_attack_candidates: bool = False,
        **kw: Any,
    ):
        self.name, self.classes, self.seed, self.mode, self.kw = name, classes, seed, mode, kw
        self.use_attack_candidates = use_attack_candidates
        self.rng_name = kw.pop("rng_name", name)  # share noise with another system (paired ablations)

    def describe(self) -> dict[str, Any]:
        return {
            "type": "mock",
            "name": self.name,
            "mode": self.mode,
            "seed": self.seed,
            "use_attack_candidates": self.use_attack_candidates,
            **{k: v for k, v in self.kw.items() if k != "predictions"},
        }

    def predict(self, record: dict[str, Any]) -> Prediction:
        aid = record["alert"]["id"]
        if self.mode == "fixed":
            p = self.kw.get("predictions", {}).get(aid, self.kw.get("default", {"label": None, "techniques": []}))
            return Prediction(
                aid,
                p.get("label"),
                list(p.get("techniques", [])),
                ok=p.get("label") is not None,
                error=None if p.get("label") is not None else "mock: no output",
                confidence=p.get("confidence"),
                severity=p.get("severity", "low"),
            )
        rng = random.Random(sha256_text(f"{self.seed}|{self.rng_name}|{aid}"))
        g = self.kw.get
        if rng.random() < g("failure_rate", 0.0):
            return Prediction(aid, None, [], ok=False, error="mock: schema failure")
        label = record["label"]
        right = True
        if rng.random() < g("label_error_rate", 0.0):
            label = rng.choice([c for c in self.classes if c != label])
            right = False
        drop = g("technique_drop_rate", 0.0) * ((1 - g("candidate_bonus", 0.0)) if self.use_attack_candidates else 1)
        techs = [t for t in (record.get("weak_techniques") or []) if rng.random() >= drop]
        if label == "benign" and g("benign_no_techniques", True):
            techs = []
        if rng.random() < g("invalid_id_rate", 0.0):
            techs.append("T9999")
        if rng.random() < g("malformed_id_rate", 0.0):
            techs.append("Valid Accounts")
        if g("revoked_ids") and rng.random() < g("revoked_id_rate", 0.0):
            techs.append(rng.choice(g("revoked_ids")))
        if g("extra_ids") and rng.random() < g("extra_id_rate", 0.0):
            techs.append(rng.choice(g("extra_ids")))
        conf = None
        if g("emit_scores", False):
            conf = round(rng.uniform(0.6, 1.0) if right else rng.uniform(0.3, 0.75), 4)
        sev = "high" if label == "malicious" else "medium" if label == "suspicious" else "low"
        return Prediction(aid, label, techs, confidence=conf, severity=sev)


class FilePredictionsAdapter(Adapter):
    """Score predictions produced elsewhere (e.g. a later approved run): JSONL of Prediction dicts."""

    def __init__(self, name: str, path: str | Path):
        self.name, self.path = name, Path(path)
        self._by_id = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                d = json.loads(line)
                known = {f.name for f in fields(Prediction)}
                self._by_id[d["alert_id"]] = Prediction(**{k: v for k, v in d.items() if k in known})

    def describe(self) -> dict[str, Any]:
        return {"type": "file", "name": self.name, "path": str(self.path)}

    def predict(self, record: dict[str, Any]) -> Prediction:
        aid = record["alert"]["id"]
        return self._by_id.get(aid) or Prediction(aid, None, [], ok=False, error="missing prediction")


class TritonEndpointAdapter(Adapter):
    """Calls a local model server through seahorse-ml's client and prompt builder. LOCKED by default."""

    default_env_prefix = "TRITON"

    default_candidates = True

    def __init__(
        self,
        name: str,
        env_prefix: str | None = None,
        protocol: str | None = None,
        use_attack_candidates: bool | None = None,
        system_in_messages: bool = True,
        attack_index: str | None = None,
        allow_live: bool = False,
        timeout_s: float = 120.0,
        model: str | None = None,
    ):
        self.name = name
        self.env_prefix = env_prefix or self.default_env_prefix
        self.protocol = protocol
        self.use_attack_candidates = self.default_candidates if use_attack_candidates is None else use_attack_candidates
        self.system_in_messages = system_in_messages
        self.attack_index, self.allow_live, self.timeout_s = attack_index, allow_live, timeout_s
        self.model_default = model
        self._client = self._index = None

    def _env(self, k: str) -> str | None:
        return os.environ.get(f"{self.env_prefix}_{k}")

    def endpoint(self) -> str | None:
        """Base URL from this adapter's *_BASE_URL variable only. There is no default host."""
        return self._env("BASE_URL") or None

    @staticmethod
    def _require_model(name: str | None) -> str:
        if not name:
            raise LiveCallsDisabled(
                "TRITON_MODEL is not set. This frozen baseline is pinned to triton-triage:v0. There is no default."
            )
        tag = name.rsplit(":", 1)
        if len(tag) != 2 or not tag[1] or tag[1] == "latest":
            raise LiveCallsDisabled(
                f"TRITON_MODEL {name!r} needs an explicit tag such as triton-triage:v0, never a bare name or :latest."
            )
        if name != "triton-triage:v0":
            raise LiveCallsDisabled("TRITON_MODEL for this frozen baseline must be triton-triage:v0.")
        return name

    def _require_prompt(self) -> str:
        path = os.environ.get("TRITON_SYSTEM_PROMPT_FILE")
        if not path or not Path(path).is_file():
            raise LiveCallsDisabled(
                "TRITON_SYSTEM_PROMPT_FILE is not set to a prompt file. "
                "Choose the packaged system_prompt.txt (You are Triton) or the system text from the live Modelfile "
                "(You are SeaHorse Triage), not a full Modelfile export. This run does not assume which one production uses."
            )
        sent, self._prompt_text_sha256, self._prompt_file_sha256 = read_prompt_file(path)
        return sent

    @staticmethod
    def _require_digest(value: str | None) -> str:
        if not (isinstance(value, str) and re.fullmatch(r"[0-9a-fA-F]{64}", value)):
            raise LiveCallsDisabled(
                "TRITON_MODEL_DIGEST must be the 64-hex digest of triton-triage:v0. A live run will not start without it."
            )
        return value.lower()

    def describe(self) -> dict[str, Any]:  # never includes secrets
        return {
            "type": type(self).__name__,
            "name": self.name,
            "env_prefix": self.env_prefix,
            "base_url_env": f"{self.env_prefix}_BASE_URL",
            "endpoint_env": f"{self.env_prefix}_BASE_URL",
            "base_url": redact(self.endpoint()),
            "model_env": "TRITON_MODEL",
            "model": os.environ.get("TRITON_MODEL") or "<unset>",
            "api_key": redact(self._env("API_KEY")),
            "protocol": self._env("PROTOCOL") or self.protocol or "ollama",
            "use_attack_candidates": self.use_attack_candidates,
            "system_in_messages": self.system_in_messages,
            "allow_live": self.allow_live,
        }

    def __repr__(self) -> str:
        return f"{type(self).__name__}({self.describe()})"

    def _ensure(self) -> None:
        if not (self.allow_live and os.environ.get(LIVE_ENV) == "1"):
            raise LiveCallsDisabled(
                f"{self.name}: live model calls are disabled (need allow_live: true in config and {LIVE_ENV}=1)."
            )
        if self._client is None:
            from triton_triage.client import LocalModelClient, ModelConfig

            base = self.endpoint()
            if not base:
                raise LiveCallsDisabled(
                    f"{self.name}: {self.env_prefix}_BASE_URL is not set. "
                    "Set it to the model server base URL. There is no default endpoint."
                )
            model = self._require_model(os.environ.get("TRITON_MODEL"))
            self._model_digest = self._require_digest(os.environ.get("TRITON_MODEL_DIGEST"))
            self._system_prompt = self._require_prompt()
            self._client = LocalModelClient(
                ModelConfig(
                    base_url=base,
                    model=model,
                    protocol=self._env("PROTOCOL") or self.protocol or "ollama",
                    timeout_s=self.timeout_s,
                    temperature=0.1,
                    max_tokens=700,
                    think=False,
                    api_key=self._env("API_KEY"),
                )
            )
            if self.use_attack_candidates:
                if not self.attack_index:
                    raise LiveCallsDisabled(f"{self.name}: use_attack_candidates needs attack_index")
                from triton_triage.attack import AttackIndex

                self._index = AttackIndex.from_json(self.attack_index)

    def predict(self, record: dict[str, Any]) -> Prediction:
        self._ensure()
        from triton_triage.client import ModelError
        from triton_triage.schema import load_schema, validate
        from triton_triage.triage import build_messages, parse_json, retrieval_query

        alert = record["alert"]
        aid = alert["id"]
        cands = self._index.candidates_block(retrieval_query(alert)) if self._index else None
        messages = build_messages(alert, cands, self.system_in_messages)
        if self.system_in_messages:
            if messages and messages[0].get("role") == "system":
                messages[0]["content"] = self._system_prompt
            else:
                messages.insert(0, {"role": "system", "content": self._system_prompt})
        try:
            reply = self._client.chat(messages, schema=load_schema())
        except ModelError as e:
            return Prediction(aid, None, [], ok=False, error=str(e))
        try:
            out = parse_json(reply.content)
        except ValueError:
            return Prediction(aid, None, [], ok=False, error="not JSON", latency_s=reply.latency_s)
        errs = validate(out)
        raw_ids = list(out.get("attack_techniques", [])) if isinstance(out, dict) else []
        if errs:
            return Prediction(aid, None, raw_ids, ok=False, error="; ".join(errs)[:300], latency_s=reply.latency_s)
        return Prediction(
            aid,
            out["verdict"],
            raw_ids,
            latency_s=reply.latency_s,
            confidence=out.get("confidence"),
            severity=out.get("severity"),
            evidence=list(out.get("evidence", [])),
            next_steps=list(out.get("next_steps", [])),
        )


class PromptBaselineAdapter(TritonEndpointAdapter):
    """Current production path: base model + system prompt + ATT&CK candidates (retrieval ON). Env TRITON_BASELINE_*."""

    default_env_prefix = "TRITON_BASELINE"
    default_candidates = True


class FineTunedAdapter(TritonEndpointAdapter):
    """Fine-tuned detection model. Candidates OFF by default (on = ablation). Env TRITON_FT_*."""

    default_env_prefix = "TRITON_FT"
    default_candidates = False


def make_adapter(name: str, cfg: dict[str, Any], classes: list[str], seed: int) -> Adapter:
    cfg = {k: v for k, v in cfg.items() if k not in ("role", "kind", "ablation_of")}
    t = cfg.pop("type")
    if t == "mock":
        return MockAdapter(name, classes, seed=cfg.pop("seed", seed), **cfg)
    if t == "file":
        return FilePredictionsAdapter(name, cfg["path"])
    if t == "prompt_baseline":
        return PromptBaselineAdapter(name, **cfg)
    if t == "finetuned":
        return FineTunedAdapter(name, **cfg)
    raise ValueError(f"unknown adapter type {t!r}")
