"""Money cap, editable price file and model-per-role settings for the own loop.

Price file (optional, user-edited JSON):

    {
      "models": {
        "model-name": {"input_per_million": 1.5, "output_per_million": 6.0}
      }
    }

The first readable file wins: ``KAIKEN_PRICES_FILE``, the project's
``.kaiken/prices.json``, then the user config (``~/.config/kaiken/prices.json``). A
model missing from the file has no price: its cost is reported as unknown and a
cap cannot be enforced, so a cap with an unknown model is refused up front. The
cost of a call is known only after it, so the last call can go a little over the cap.

Model settings (optional, ``.kaiken/models.json``, ``~/.config/kaiken/models.json``
or ``KAIKEN_MODELS_FILE``):

    {"root_model": "...", "helper_model": "...", "fallbacks": ["..."], "rest_minutes": 5}

Standard library only.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

PRICES_FILE = "prices.json"
MODELS_FILE = "models.json"
PRICES_ENV = "KAIKEN_PRICES_FILE"
MODELS_ENV = "KAIKEN_MODELS_FILE"
HELPER_CAP_FRACTION = 0.9
DEFAULT_REST_MINUTES = 5.0


@dataclass(frozen=True)
class Price:
    input_per_million: float
    output_per_million: float


def _user_config_file(name: str) -> Path | None:
    base = os.environ.get("XDG_CONFIG_HOME")
    root = Path(base) if base else Path.home() / ".config"
    candidate = root / "kaiken" / name
    return candidate if candidate.is_file() else None


def _read_json_file(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number < 0 or number != number:
        return None
    return number


@dataclass
class PriceBook:
    """Model prices loaded from an optional user-edited file. Unknown models have no price."""

    models: dict[str, Price] = field(default_factory=dict)

    @classmethod
    def load(cls, root: str | Path, price_file: str = "") -> PriceBook:
        candidates: list[Path] = []
        if price_file:
            candidates.append(Path(price_file))
        env_file = os.environ.get(PRICES_ENV, "").strip()
        if env_file:
            candidates.append(Path(env_file))
        candidates.append(Path(root) / ".kaiken" / PRICES_FILE)
        user = _user_config_file(PRICES_FILE)
        if user is not None:
            candidates.append(user)
        data: dict[str, Any] | None = None
        for path in candidates:
            if path.is_file():
                data = _read_json_file(path)
                if data is not None:
                    break
        book = cls()
        raw_models = data.get("models") if isinstance(data, dict) else None
        if not isinstance(raw_models, dict):
            return book
        for name, raw in raw_models.items():
            if not isinstance(name, str) or not name.strip() or not isinstance(raw, dict):
                continue
            input_price = _number(raw.get("input_per_million"))
            output_price = _number(raw.get("output_per_million"))
            if input_price is None or output_price is None:
                continue
            book.models[name.strip()] = Price(input_price, output_price)
        return book

    def price(self, model: str) -> Price | None:
        return self.models.get(model)


def cost_of_usage(usage: dict[str, Any], price: Price) -> float:
    """Dollar cost of one call from its usage counts."""
    input_tokens = usage.get("input_tokens")
    if input_tokens is None:
        input_tokens = usage.get("prompt_tokens", 0)
    output_tokens = usage.get("output_tokens")
    if output_tokens is None:
        output_tokens = usage.get("completion_tokens", 0)
    cached = usage.get("cache_read_input_tokens", 0)
    total_in = max(0.0, float(input_tokens or 0)) + max(0.0, float(cached or 0))
    total_out = max(0.0, float(output_tokens or 0))
    return (total_in * price.input_per_million + total_out * price.output_per_million) / 1_000_000


class CostTracker:
    """Spend counted per model call from usage. Helpers stop at 90 percent of the cap."""

    def __init__(
        self,
        prices: PriceBook,
        *,
        cap_usd: float | None = None,
        helper_fraction: float = HELPER_CAP_FRACTION,
    ) -> None:
        if cap_usd is not None and (
            isinstance(cap_usd, bool) or not isinstance(cap_usd, (int, float)) or cap_usd <= 0
        ):
            raise ValueError("cap_usd must be a positive number")
        self.prices = prices
        self.cap_usd = float(cap_usd) if cap_usd is not None else None
        self.helper_fraction = helper_fraction
        self.spent_usd = 0.0
        self.calls = 0
        self.by_model: dict[str, float] = {}
        self.unknown_models: list[str] = []
        self.unknown_calls = 0

    def record(self, model: str, usage: dict[str, Any]) -> float | None:
        """Count one model call. Returns its cost in USD, or None when the price is unknown."""
        self.calls += 1
        price = self.prices.price(model)
        if price is None:
            self.unknown_calls += 1
            if model not in self.unknown_models:
                self.unknown_models.append(model)
            return None
        cost = cost_of_usage(usage if isinstance(usage, dict) else {}, price)
        self.spent_usd += cost
        self.by_model[model] = self.by_model.get(model, 0.0) + cost
        return cost

    def can_call(self, role: str, model: str) -> tuple[bool, str]:
        """Whether a call may start. Never lets a capped run use a model with no price."""
        if self.prices.price(model) is None:
            if self.cap_usd is not None:
                return False, (
                    f"no price for model {model!r}, so the ${self.cap_usd:.2f} cost cap "
                    "cannot be enforced. Add it to .kaiken/prices.json or drop --max-cost."
                )
            return True, ""
        if self.cap_usd is None:
            return True, ""
        limit = self.cap_usd
        if role == "helper":
            limit = self.cap_usd * self.helper_fraction
            if self.spent_usd >= limit:
                return False, (
                    f"helpers stop at 90% of the cost cap (${limit:.2f} of ${self.cap_usd:.2f} "
                    f"spent ${self.spent_usd:.4f}); the root agent keeps the rest to finish the report"
                )
            return True, ""
        if self.spent_usd >= limit:
            return False, (f"cost cap reached (${self.cap_usd:.2f} spent ${self.spent_usd:.4f})")
        return True, ""

    def summary(self) -> dict[str, Any]:
        known = not self.unknown_models
        note = "cost in USD from the editable price file"
        if not known:
            note = (
                "cost is unknown for model(s) with no price: "
                + ", ".join(self.unknown_models)
                + ". The reported spend does not include them."
            )
        out: dict[str, Any] = {
            "cap_usd": self.cap_usd,
            "spent_usd": round(self.spent_usd, 6),
            "remaining_usd": round(max(0.0, self.cap_usd - self.spent_usd), 6)
            if self.cap_usd is not None
            else None,
            "helper_stop_usd": round(self.cap_usd * self.helper_fraction, 6)
            if self.cap_usd is not None
            else None,
            "calls": self.calls,
            "by_model": {key: round(value, 6) for key, value in self.by_model.items()},
            "unknown_models": list(self.unknown_models),
            "unknown_calls": self.unknown_calls,
            "cost_known": known,
            "note": note,
        }
        return out


@dataclass
class ModelSettings:
    """Model per role from an optional user-edited settings file."""

    root_model: str = ""
    helper_model: str = ""
    fallbacks: list[str] = field(default_factory=list)
    rest_minutes: float = DEFAULT_REST_MINUTES


def load_model_settings(root: str | Path, models_file: str = "") -> ModelSettings:
    candidates: list[Path] = []
    if models_file:
        candidates.append(Path(models_file))
    env_file = os.environ.get(MODELS_ENV, "").strip()
    if env_file:
        candidates.append(Path(env_file))
    candidates.append(Path(root) / ".kaiken" / MODELS_FILE)
    user = _user_config_file(MODELS_FILE)
    if user is not None:
        candidates.append(user)
    data: dict[str, Any] | None = None
    for path in candidates:
        if path.is_file():
            data = _read_json_file(path)
            if data is not None:
                break
    if not isinstance(data, dict):
        return ModelSettings()
    settings = ModelSettings()
    raw_root = data.get("root_model")
    if isinstance(raw_root, str) and raw_root.strip():
        settings.root_model = raw_root.strip()
    raw_helper = data.get("helper_model")
    if isinstance(raw_helper, str) and raw_helper.strip():
        settings.helper_model = raw_helper.strip()
    raw_fallbacks = data.get("fallbacks")
    if isinstance(raw_fallbacks, list):
        settings.fallbacks = [
            item.strip() for item in raw_fallbacks if isinstance(item, str) and item.strip()
        ]
    rest = _number(data.get("rest_minutes"))
    if rest is not None and rest > 0:
        settings.rest_minutes = rest
    return settings
