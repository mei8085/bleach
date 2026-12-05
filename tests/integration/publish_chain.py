"""发布链参考实现：清洗 -> 自动链接 -> 策略拒绝 -> 离线发布 HTML。

这是集成测试中的“被测发布系统”的最小忠实实现，全部使用 Bleach 的
公开 API，不修改 ``bleach`` 包源码：

1. :func:`bleach.clean`：按发布方显式配置的标签 / 属性 / 协议白名单清洗
   作者提交的富文本（``<script>``、事件属性、``javascript:`` 等在此层
   被移除或转义）；
2. :func:`bleach.linkify`：识别正文中的 URL 并生成 ``<a>``，同时对
   作者原文中已有的 ``<a>`` 与新识别的链接统一执行回调列表。

拒绝策略以 Bleach 公开回调约定落地（见 ``docs/linkify.rst``）::

    def callback(attrs, new=False):
        # attrs[(None, "href")] 是目标；attrs["_text"] 是可见文字
        # new=False -> 作者已有 <a>；new=True -> 自动识别生成的 <a>
        ...
        return attrs      # 放行，交给后续回调
        return None       # 拒绝：Bleach 停止后续回调并丢弃 <a>，
                          # 只保留 innerText / 匹配到的原文

关键安全性质由 Bleach 本身的契约保证：任一回调返回 ``None`` 后，
:meth:`bleach.linkifier.LinkifyFilter.apply_callbacks` 立即短路返回，
排在后面的回调不会再执行，因此“后续回调恢复导航”在同一次 linkify
中不可能发生。
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Callable, Sequence

# 允许直接以脚本方式运行（python tests/integration/publish_chain.py）：
# 脚本目录是 tests/integration，而 bleach 包位于仓库根，需先补路径。
HERE = Path(__file__).resolve().parent
_REPO_ROOT = HERE.parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import bleach  # noqa: E402
from bleach import callbacks as bleach_callbacks  # noqa: E402

try:  # 作为 tests/integration 下的同级模块被 pytest / 脚本导入
    from policy import (
        CODE_SKIP_TAGS,
        PUBLISHER_POLICY,
        RejectionPolicy,
        classify_target,
    )
except ImportError:  # pragma: no cover - 包式导入兜底
    from .policy import (  # type: ignore
        CODE_SKIP_TAGS,
        PUBLISHER_POLICY,
        RejectionPolicy,
        classify_target,
    )

#: 材料目录。
MATERIALS_DIR = HERE / "materials"
SUBMISSIONS_DIR = MATERIALS_DIR / "submissions"
EXPECTED_DIR = MATERIALS_DIR / "expected"
NEGATIVE_DIR = MATERIALS_DIR / "negative"

#: 发布方显式配置的清洗白名单：Bleach 默认白名单 + 段落/代码块/锚点 id。
#: ``pre`` 不在 Bleach 默认 ALLOWED_TAGS 中，代码展示区需要显式加入。
PUBLISH_TAGS: frozenset[str] = frozenset(bleach.sanitizer.ALLOWED_TAGS) | {
    "p",
    "pre",
}

#: 发布方显式配置的属性白名单。
PUBLISH_ATTRIBUTES: dict[str, list[str]] = {
    "a": ["href", "title"],
    "abbr": ["title"],
    "acronym": ["title"],
    "p": ["id"],
}

#: 代码展示标签在自动链接阶段保持惰性。
PUBLISH_SKIP_TAGS: frozenset[str] = frozenset(CODE_SKIP_TAGS)

#: 决策记录事件类型（供集成测试观察“同一规则”是否覆盖两类链接）。
DecisionRecorder = Callable[[dict], None]


def make_rejection_callback(
    policy: RejectionPolicy = PUBLISHER_POLICY,
    *,
    on_decision: DecisionRecorder | None = None,
) -> Callable[[dict, bool], dict | None]:
    """构造发布方拒绝策略对应的 Bleach 回调。

    回调严格遵守公开约定：签名 ``(attrs, new=False)``，读取
    ``attrs[(None, "href")]``；策略拒绝时返回 ``None``，否则原样返回
    ``attrs``（可被后续回调继续加工）。

    :param policy: 发布方显式策略，默认使用 :data:`PUBLISHER_POLICY`。
    :param on_decision: 可选观察钩子，收到
        ``{"new": bool, "href": str|None, "verdict": TargetVerdict}``。
    """

    def rejection_callback(attrs: dict, new: bool = False) -> dict | None:
        href = attrs.get((None, "href"))
        verdict = classify_target(href, policy)
        if on_decision is not None:
            on_decision({"new": new, "href": href, "verdict": verdict})
        if not verdict.allowed:
            # Bleach 契约：返回 None -> 停止后续回调，链接被移除，
            # 作者锚点保留 innerText，自动链接保留匹配原文。
            return None
        return attrs

    return rejection_callback


def build_publisher_callbacks(
    policy: RejectionPolicy = PUBLISHER_POLICY,
    *,
    on_decision: DecisionRecorder | None = None,
    extra_callbacks: Sequence[Callable[[dict, bool], dict | None]] = (),
    add_nofollow: bool = True,
) -> list[Callable[[dict, bool], dict | None]]:
    """组装发布链的回调列表。

    顺序即契约优先级：**拒绝策略必须排在最前**；``extra_callbacks``
    位于拒绝策略之后（仅对存活链接执行）；最后追加 Bleach 官方
    ``nofollow`` 硬化回调（与 ``bleach.linkify`` 默认行为一致）。
    """
    callbacks: list[Callable[[dict, bool], dict | None]] = [
        make_rejection_callback(policy, on_decision=on_decision)
    ]
    callbacks.extend(extra_callbacks)
    if add_nofollow:
        callbacks.append(bleach_callbacks.nofollow)
    return callbacks


def clean_submission(
    text: str,
    *,
    tags: frozenset[str] = PUBLISH_TAGS,
    attributes: dict[str, list[str]] = PUBLISH_ATTRIBUTES,
) -> str:
    """发布链第一阶段：按发布方白名单清洗。"""
    return bleach.clean(text, tags=set(tags), attributes=attributes)


def linkify_published(
    cleaned: str,
    *,
    callbacks: Sequence[Callable[[dict, bool], dict | None]] | None = None,
    skip_tags: frozenset[str] = PUBLISH_SKIP_TAGS,
) -> str:
    """发布链第二阶段：自动链接 + 统一策略回调（代码区惰性）。"""
    if callbacks is None:
        callbacks = build_publisher_callbacks()
    return bleach.linkify(cleaned, callbacks=list(callbacks), skip_tags=set(skip_tags))


def publish_fragment(
    text: str,
    *,
    callbacks: Sequence[Callable[[dict, bool], dict | None]] | None = None,
    tags: frozenset[str] = PUBLISH_TAGS,
    attributes: dict[str, list[str]] = PUBLISH_ATTRIBUTES,
    skip_tags: frozenset[str] = PUBLISH_SKIP_TAGS,
) -> str:
    """完整发布链：清洗 -> 自动链接/策略拒绝 -> 可离线发布的 HTML 片段。"""
    cleaned = clean_submission(text, tags=tags, attributes=attributes)
    return linkify_published(cleaned, callbacks=callbacks, skip_tags=skip_tags)


def publish_and_record(text: str, **kwargs) -> tuple[str, list[dict]]:
    """运行标准发布链并返回 ``(发布HTML, 策略决策记录)``。"""
    decisions: list[dict] = []
    callbacks = build_publisher_callbacks(on_decision=decisions.append)
    output = publish_fragment(text, callbacks=callbacks, **kwargs)
    return output, decisions


def read_material(path: Path) -> str:
    """以 UTF-8 读取离线 HTML 材料。"""
    return path.read_text(encoding="utf-8")


if __name__ == "__main__":  # pragma: no cover - 手动探查入口
    for material in sorted(SUBMISSIONS_DIR.glob("*.html")):
        published, decisions = publish_and_record(read_material(material))
        print(f"=== {material.name} ===")
        print(published)
        blocked = [d for d in decisions if not d["verdict"].allowed]
        print(f"--- blocked decisions: {len(blocked)}")
        for d in blocked:
            print("   ", d["new"], d["href"], d["verdict"].reason, d["verdict"].host)
