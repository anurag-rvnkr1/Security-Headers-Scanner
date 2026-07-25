"""Configuration precedence: defaults, config file, environment, then CLI overrides."""

from __future__ import annotations

import os
import tomllib
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field


class ScannerSettings(BaseModel):
    """Application-wide defaults that can safely be overridden per scan."""

    model_config = ConfigDict(extra="forbid")

    timeout_seconds: float = Field(default=10.0, gt=0, le=120)
    retries: int = Field(default=2, ge=0, le=5)
    follow_redirects: bool = True
    max_redirects: int = Field(default=10, ge=0, le=20)
    verify_tls: bool = True
    allow_private_network: bool = False
    user_agent: str = "Security-Headers-Scanner/1.0"


def _load_file(path: Path) -> dict[str, Any]:
    if path.suffix.lower() in {".yaml", ".yml"}:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    elif path.suffix.lower() == ".toml":
        with path.open("rb") as handle:
            loaded = tomllib.load(handle)
    else:
        raise ValueError("configuration file must be YAML or TOML")
    if loaded is None:
        return {}
    if not isinstance(loaded, dict):
        raise ValueError("configuration root must be a mapping")
    candidate = loaded.get("scanner", loaded)
    if not isinstance(candidate, dict):
        raise ValueError("scanner configuration must be a mapping")
    return {str(key): value for key, value in candidate.items()}


def _environment_values() -> dict[str, Any]:
    mapping: dict[str, Any] = {}
    for field_name in ScannerSettings.model_fields:
        key = f"SHS_{field_name.upper()}"
        if key in os.environ:
            mapping[field_name] = os.environ[key]
    return mapping


def load_settings(
    path: Path | None = None, overrides: dict[str, Any] | None = None
) -> ScannerSettings:
    """Load settings with documented precedence and typed validation."""
    values: dict[str, Any] = {}
    if path is not None:
        values.update(_load_file(path))
    values.update(_environment_values())
    values.update({key: value for key, value in (overrides or {}).items() if value is not None})
    return ScannerSettings.model_validate(values)
