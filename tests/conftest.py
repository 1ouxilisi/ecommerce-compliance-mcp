"""全局测试环境清理：避免宿主环境中的锚点历史链配置污染测试。"""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def _clean_global_anchor_history_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AUDIT_ANCHOR_HISTORY_PATH", raising=False)
    monkeypatch.delenv("API_KEYS_FILE", raising=False)