"""发布方显式配置的链接拒绝策略（集成测试的预期事实源）。

本模块只依赖 Python 标准库，不依赖 Bleach，因此可以被发布链回调与
离线 HTML 审计器共同复用：

* :mod:`publish_chain` 把 :class:`RejectionPolicy` 包装成符合 Bleach
  公开回调约定的 ``callback(attrs, new=False)``；
* :mod:`html_auditor` 用独立的标准库解析器枚举已发布 HTML 中所有可点击
  的 ``<a href>``，再用同一策略判定。

策略语义（发布方显式配置，测试以此为预期）：

1. URI 协议命中 ``blocked_schemes``（如 ``javascript:`` / ``data:``）
   一律拒绝；
2. 链接的**实际导航主机**（URL 解析后的 hostname，忽略用户信息）精确
   命中或为 ``blocked_hosts`` 中任一主机的子域时拒绝；
3. 大小写、尾部点、首尾空白/控制字符、HTML 实体编码等归一化后再判定，
   防止低级混淆绕过；
4. 无法解析的目标按失败关闭（fail-closed）处理；
5. 站内相对路径（``/path``）、页内锚点（``#fragment``）、查询串等
   没有外部主机的目标放行；查询串/路径中恰好出现被封主机名字符串
   不影响判定——导航目的地由 hostname 决定。
"""

from __future__ import annotations

import html as _html
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

#: 代码展示标签：这些标签内部的文本不参与自动识别（惰性）。
CODE_SKIP_TAGS: tuple[str, ...] = ("pre", "code")


@dataclass(frozen=True)
class TargetVerdict:
    """对一个链接目标的判定结果。"""

    allowed: bool
    reason: str
    """``allow`` / ``blocked-scheme`` / ``blocked-host`` / ``unparseable``"""
    host: str | None
    scheme: str


@dataclass(frozen=True)
class RejectionPolicy:
    """发布方显式配置的拒绝策略。

    :param blocked_hosts: 被拒绝的风险主机名（精确匹配 + 子域匹配）。
    :param blocked_schemes: 被拒绝的 URI 协议（小写）。
    """

    blocked_hosts: tuple[str, ...]
    blocked_schemes: tuple[str, ...]

    def classify(self, href: str | None) -> TargetVerdict:
        return classify_target(href, self)


#: 本任务中发布方上线的拒绝策略。域名均使用文档保留后缀
#: （example.com / example.org / example.net / example.io 的合成子域），
#: 离线材料与测试不会触及任何真实站点。
PUBLISHER_POLICY: RejectionPolicy = RejectionPolicy(
    blocked_hosts=(
        "risky.example.com",
        "phish.example.org",
        "malware.example.net",
        "evil.example.io",
    ),
    blocked_schemes=("javascript", "data", "vbscript", "file"),
)

# 匹配“裸域名”形态的作者 href（如 href="risky.example.com/path"）。
_BARE_DOMAIN_RE = re.compile(r"^([a-z0-9._-]+)(?::\d+)?(?:/|$)", re.IGNORECASE)

# 浏览器 / Bleach 清洗器在 URI 判定前会剥离的空白与 C0/DEL 控制字符。
_STRIP_CHARS_RE = re.compile(r"[\s\x00-\x20\x7f]")


def normalize_href(href: str) -> str:
    """解码 HTML 实体并剥离空白/控制字符，得到用于判定的归一化目标。"""
    return _STRIP_CHARS_RE.sub("", _html.unescape(href or ""))


def _host_matches(host: str, blocked: str) -> bool:
    host = host.lower().rstrip(".")
    blocked = blocked.lower().rstrip(".")
    return host == blocked or host.endswith("." + blocked)


def classify_target(
    href: str | None, policy: RejectionPolicy = PUBLISHER_POLICY
) -> TargetVerdict:
    """判定单个 ``href`` 目标是否被策略拒绝（纯函数）。"""
    if href is None or href == "":
        # 没有 href 的 <a> 不是导航目标；空 href 指向当前页，不属风险地址。
        return TargetVerdict(True, "allow", None, "")

    raw = normalize_href(href)

    try:
        parsed = urlsplit(raw)
    except ValueError:
        # 例如畸形的 IPv6 字面量：无法确认目的地时失败关闭。
        return TargetVerdict(False, "unparseable", None, "")

    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower().rstrip(".") or None

    # 作者可能直接写裸域名（<a href="risky.example.com/x">）：
    # 没有 scheme/netloc 时 urlsplit 会把它放进 path，这里按域名形态补判。
    if scheme == "" and host is None and not raw.startswith(("/", "#", "?")):
        match = _BARE_DOMAIN_RE.match(raw)
        if match is not None and "." in match.group(1):
            host = match.group(1).lower().rstrip(".")
            scheme = "http"

    if scheme in policy.blocked_schemes:
        return TargetVerdict(False, "blocked-scheme", host, scheme)

    if host is not None and any(
        _host_matches(host, blocked) for blocked in policy.blocked_hosts
    ):
        return TargetVerdict(False, "blocked-host", host, scheme)

    return TargetVerdict(True, "allow", host, scheme)


def is_blocked(href: str | None, policy: RejectionPolicy = PUBLISHER_POLICY) -> bool:
    """便捷谓词：该目标是否被拒绝。"""
    return not classify_target(href, policy).allowed
