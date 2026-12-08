"""请求/响应模型。"""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict


class CheckOptions(BaseModel):
    model_config = ConfigDict(extra="ignore")

    return_suggestion: bool = True


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    text: str
    options: CheckOptions | None = None


class BatchCheckRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    texts: list[str]
    options: CheckOptions | None = None
