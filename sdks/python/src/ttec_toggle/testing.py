"""Deterministic pytest fixture plugin for Toggle Python SDK."""

from __future__ import annotations

from typing import Any, Iterator, Mapping

import pytest

from ttec_toggle.client import ToggleClient, get_client
from ttec_toggle.evaluator import EvaluationDetails


class DeterministicProvider:
    """In-memory deterministic provider for unit and integration tests."""

    def __init__(self, overrides: Mapping[str, Any] | None = None) -> None:
        self._overrides: dict[str, Any] = dict(overrides or {})
        self.history: list[tuple[str, Any, dict[str, Any]]] = []

    def set(self, key: str, value: Any) -> None:
        self._overrides[key] = value

    def delete(self, key: str) -> None:
        self._overrides.pop(key, None)

    def clear(self) -> None:
        self._overrides.clear()
        self.history.clear()

    def evaluate(
        self,
        flag_key: str,
        default_value: Any,
        context: dict[str, Any],
        expected_type: type | tuple[type, ...] | None = None,
    ) -> EvaluationDetails:
        if flag_key not in self._overrides:
            self.history.append((flag_key, default_value, dict(context)))
            return EvaluationDetails(
                flag_key=flag_key,
                value=default_value,
                reason="DEFAULT",
                error_code="FLAG_NOT_FOUND",
            )
        val = self._overrides[flag_key]
        self.history.append((flag_key, val, dict(context)))
        if expected_type is not None:
            wrong_bool = isinstance(val, bool) and expected_type is int
            if wrong_bool or not isinstance(val, expected_type):
                return EvaluationDetails(
                    flag_key=flag_key,
                    value=default_value,
                    reason="ERROR",
                    error_code="TYPE_MISMATCH",
                )
        return EvaluationDetails(
            flag_key=flag_key,
            value=val,
            variant=str(val),
            reason="STATIC",
        )


class FlagOverrideController:
    """Fixture helper allowing tests to override flags on a ToggleClient cleanly."""

    def __init__(self, client: ToggleClient) -> None:
        self._client = client
        self._provider = DeterministicProvider()
        self._prev_state = client.provider.state
        self._prev_provider = client.provider.set_provider_override(self._provider)

    def set(self, key: str, value: Any) -> None:
        self._provider.set(key, value)

    def update(self, values: Mapping[str, Any]) -> None:
        for k, v in values.items():
            self._provider.set(k, v)

    def delete(self, key: str) -> None:
        self._provider.delete(key)

    @property
    def history(self) -> list[tuple[str, Any, dict[str, Any]]]:
        return list(self._provider.history)

    def restore(self) -> None:
        self._client.provider.restore_provider(self._prev_provider, self._prev_state)


@pytest.fixture
def toggle_flags_override() -> Iterator[FlagOverrideController]:
    """Pytest fixture that overrides flags on the active ToggleClient and restores on teardown."""
    controller = FlagOverrideController(get_client())
    try:
        yield controller
    finally:
        controller.restore()


@pytest.fixture
def toggle_overrides(
    toggle_flags_override: FlagOverrideController,
) -> FlagOverrideController:
    """Alias for toggle_flags_override matching Blueprint §12.1."""
    return toggle_flags_override
