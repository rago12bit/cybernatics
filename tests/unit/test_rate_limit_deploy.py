"""The rate-limit settings docs/identity.md documents reach the API in both shipped deployments."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
SETTINGS = [
    "SEKUROVA_RATE_LIMIT_PER_MINUTE",
    "SEKUROVA_RATE_LIMIT_AUTH_FAILURES",
    "FORWARDED_ALLOW_IPS",
]


@pytest.mark.parametrize("name", SETTINGS)
def test_compose_passes_the_setting_to_the_api(name: str) -> None:
    compose = yaml.safe_load((ROOT / "docker-compose.yml").read_text())
    assert compose["services"]["api"]["environment"][name].startswith(f"${{{name}:-")


@pytest.mark.parametrize("name", SETTINGS)
def test_helm_passes_the_setting_to_the_api(name: str) -> None:
    template = (ROOT / "helm/sekurova/templates/api.yaml").read_text()
    found = re.search(rf"- name: {name}\n\s+value: {{{{ \.Values\.api\.([\w.]+) ", template)
    assert found, f"{name} is not in the API's environment"
    value = yaml.safe_load((ROOT / "helm/sekurova/values.yaml").read_text())["api"]
    for key in found[1].split("."):
        value = value[key]
    assert str(value) != ""
