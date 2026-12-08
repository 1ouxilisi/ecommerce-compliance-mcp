"""请求/响应模型。"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

Industry = Literal["general", "jadeite", "cosmetics", "food"]
Platform = Literal["douyin", "kuaishou", "shipinhao", "taobao"]


class CheckOptions(BaseModel):
    model_config = ConfigDict(extra="ignore")

    return_suggestion: bool = True
    industry: Industry = "general"
    platform: Platform = "douyin"


class CheckRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    text: str
    options: CheckOptions | None = None


class BatchCheckRequest(BaseModel):
    model_config = ConfigDict(extra="ignore")

    texts: list[str]
    options: CheckOptions | None = None
