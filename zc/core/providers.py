"""Provider / 模型注册表（价格、上下文窗口、路由）——runner / chat / bench 共用。

集中一张表：新增模型只改这里；/model 切换时按名字查价格与上下文窗口。
"""
from __future__ import annotations

#: 元 / 百万 token。隐式缓存命中按输入单价 20% 计。
MODEL_PRICES = {
    "deepseek-flash": dict(price_in=2.0, price_in_cached=0.04, price_out=8.0),
    "deepseek-v4-pro": dict(price_in=9.0, price_in_cached=0.30, price_out=27.0),
    "qwen4-max": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
    "kimi-k3.1-pro": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
    "glm-5.4": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
    # TODO(价格): 核对 platform.minimaxi.com 的 M4 单价（含缓存命中价）后再更新
    "MiniMax-M4": dict(price_in=10.0, price_in_cached=2.0, price_out=30.0),
}
FALLBACK_PRICE = dict(price_in=10.0, price_in_cached=2.0, price_out=30.0)

CONTEXT_TOKENS = {
    "deepseek-flash": 128_000,
    "deepseek-v4-pro": 128_000,
    "qwen4-max": 128_000,
    "glm-5.4": 128_000,
    "kimi-k3.1-pro": 256_000,
    "MiniMax-M4": 200_000,
}

NEEDED_VARS = {
    "deepseek": ["DEEPSEEK_API_KEY", "ZC_API_KEY"],
    "bailian": ["QWEN_API_KEY"],
}

BASES = {
    "deepseek": "https://api.deepseek.com",
    "bailian": "https://dashscope.aliyuncs.com/compatible-mode/v1",
    "glm": "https://open.bigmodel.cn/api/paas/v4",
    "kimi": "https://api.moonshot.cn/v1",
    "minimax": "https://api.minimaxi.com/v1",
}


def is_placeholder_key(value: str | None) -> bool:
    """看起来是示例占位符而不是真 key：空 / 全是 x / 含 <…> / your- / sk-xxx… / 重复字符。

    放在 core 层是为了让「路由」和「取 key」用同一套判断（两处判断不一致会导致
    `.env` 里留着占位符时被路由到官方端点、然后报「缺 key」而不是回退百炼）。
    重复字符规则要求 >= 4 位：真实 key 不会只有 1~3 个相同字符，而测试里的
    `GLM_API_KEY="k"` 这类短值不能被当成占位符。
    """
    v = str(value or "").strip()
    if not v:
        return True
    low = v.lower()
    if low in ("sk-xxxxxxxx", "sk-xxx", "xxx", "changeme") or set(low) <= {"x", "-", "0", "1"}:
        return True
    rest = low[3:] if low.startswith(("sk-", "sk_")) else low
    if len(rest) >= 4 and len(set(rest)) == 1:
        return True
    if "<" in v or ">" in v or low.startswith(("your", "sk-xxx", "replace")):
        return True
    return False


def _has_key(env: dict, name: str) -> bool:
    v = str(env.get(name) or "").strip()
    return bool(v) and not is_placeholder_key(v)


def prices_of(model: str) -> dict:
    return MODEL_PRICES.get(str(model), FALLBACK_PRICE)


def context_tokens_of(model: str) -> int:
    return CONTEXT_TOKENS.get(str(model), 128_000)


def provider_of(model: str, env: dict | None = None) -> str:
    """前缀路由：有对应官方 key 才直连，没有就回退百炼（占位符算没配）。"""
    m = str(model).lower()
    e = env or {}
    if m.startswith("deepseek-"):
        return "deepseek"
    if m.startswith("glm-") and _has_key(e, "GLM_API_KEY"):
        return "glm"
    if (m.startswith("kimi-") or m.startswith("moonshot")) and _has_key(e, "KIMI_API_KEY"):
        return "kimi"
    if m.startswith("minimax") and _has_key(e, "MINIMAX_API_KEY"):
        return "minimax"
    return "bailian"


def base_url_for(provider: str, env: dict) -> str:
    return (env.get("ZC_BASE_URL") or "").strip().rstrip("/") or BASES[provider]


def thinking_supported(provider: str) -> bool:
    return provider in ("deepseek", "glm")


__all__ = [
    "MODEL_PRICES", "FALLBACK_PRICE", "CONTEXT_TOKENS", "NEEDED_VARS", "BASES",
    "prices_of", "context_tokens_of", "provider_of", "base_url_for", "thinking_supported",
    "is_placeholder_key",
]
