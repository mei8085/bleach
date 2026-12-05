"""离线 HTML 安全审计器：独立于 Bleach 的“策略失效”裁判。

集成测试用它对**最终发布的 HTML 材料**做交叉验证：

* 用标准库 :class:`html.parser.HTMLParser` 重新枚举所有 ``<a href>``
  导航目标（包括属性中的 HTML 实体编码），并记录该锚点的祖先标签链
  与可见文字；
* 用发布方同一份 :class:`policy.RejectionPolicy` 判定每个目标；
* 只要存在一个被策略拒绝却仍然带 ``href`` 的 ``<a>``，
  :class:`AuditReport.ok` 即为 ``False``；命令行入口因此返回退出码 1。

这正是任务要求的判定口径：**风险目标仍可点击的输出必须判为策略失效**。

用法::

    python3 tests/integration/html_auditor.py tests/integration/materials/expected
    python3 tests/integration/html_auditor.py tests/integration/materials/negative/clickable_risky.html
"""

from __future__ import annotations

import argparse
import sys
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path

try:  # 同级模块（pytest 收集或直接脚本运行时，本目录都在 sys.path 上）
    from policy import PUBLISHER_POLICY, RejectionPolicy, TargetVerdict, classify_target
except ImportError:  # pragma: no cover - 包式导入兜底
    from .policy import (  # type: ignore
        PUBLISHER_POLICY,
        RejectionPolicy,
        TargetVerdict,
        classify_target,
    )


@dataclass(frozen=True)
class ClickableLink:
    """一个仍可点击的 ``<a href>`` 目标。"""

    href: str
    ancestors: tuple[str, ...]
    """从根到该 ``<a>`` 父节点的标签名链（小写），用于判断是否位于 code/pre。"""
    inner_text: str


@dataclass(frozen=True)
class Violation:
    """一条“风险目标仍可点击”的策略失效证据。"""

    link: ClickableLink
    verdict: TargetVerdict

    def describe(self) -> str:
        where = "/".join(self.link.ancestors) or "fragment"
        return (
            f"clickable risky link: href={self.link.href!r} "
            f"reason={self.verdict.reason} host={self.verdict.host!r} "
            f"text={self.link.inner_text!r} inside=<{where}>"
        )


@dataclass
class AuditReport:
    links: list[ClickableLink] = field(default_factory=list)
    violations: list[Violation] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        """没有任何风险目标可点击才算通过。"""
        return not self.violations

    def links_inside_code(self) -> list[ClickableLink]:
        """位于 ``<code>`` / ``<pre>`` 展示区内的锚点（代码区不应有导航）。"""
        return [
            link
            for link in self.links
            if "code" in link.ancestors or "pre" in link.ancestors
        ]


class _LinkExtractor(HTMLParser):
    """抽取所有带 ``href`` 的 ``<a>``，并维护标签栈与锚点可见文字。"""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[ClickableLink] = []
        self._stack: list[str] = []
        self._current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._stack.append(tag.lower())
        if tag.lower() == "a":
            attr_map = {name.lower(): value for name, value in attrs}
            self._current = {
                "href": attr_map.get("href"),
                "ancestors": tuple(self._stack[:-1]),
                "text_parts": [],
            }

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        # 容错：自闭合的 <a .../> 虽不合规，但若带 href 仍视为可点击目标。
        if tag.lower() == "a":
            attr_map = {name.lower(): value for name, value in attrs}
            href = attr_map.get("href")
            if href is not None:
                self.links.append(
                    ClickableLink(
                        href=href,
                        ancestors=tuple(self._stack),
                        inner_text="",
                    )
                )

    def handle_data(self, data: str) -> None:
        if self._current is not None:
            self._current["text_parts"].append(data)

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "a" and self._current is not None:
            current = self._current
            # 只有带 href 属性的 <a> 才是导航目标；clean 可能保留
            # 被剥离协议后仅剩的无 href <a>，它不可点击，不计入。
            if current["href"] is not None:
                self.links.append(
                    ClickableLink(
                        href=current["href"],
                        ancestors=current["ancestors"],
                        inner_text="".join(current["text_parts"]).strip(),
                    )
                )
            self._current = None

        # 维护标签栈；对不规范嵌套做防御性弹出，避免祖先链永久失真。
        if tag in self._stack:
            while self._stack:
                top = self._stack.pop()
                if top == tag:
                    break

    def close(self) -> None:  # type: ignore[override]
        super().close()
        # 文档末尾仍未闭合的 <a>（材料一般不会出现）也登记为可点击。
        if self._current is not None and self._current["href"] is not None:
            current = self._current
            self.links.append(
                ClickableLink(
                    href=current["href"],
                    ancestors=current["ancestors"],
                    inner_text="".join(current["text_parts"]).strip(),
                )
            )
            self._current = None


def audit_html(
    html_text: str, policy: RejectionPolicy = PUBLISHER_POLICY
) -> AuditReport:
    """审计一段已发布 HTML：枚举可点击链接并应用拒绝策略。"""
    extractor = _LinkExtractor()
    extractor.feed(html_text)
    extractor.close()

    report = AuditReport(links=extractor.links)
    for link in extractor.links:
        if link.href == "":
            # <a href=""> 指向当前页；无 href 的 <a> 不会进入 links。
            continue
        verdict = classify_target(link.href, policy)
        if not verdict.allowed:
            report.violations.append(Violation(link=link, verdict=verdict))
    return report


def audit_file(path: Path, policy: RejectionPolicy = PUBLISHER_POLICY) -> AuditReport:
    """审计一个离线 HTML 文件。"""
    return audit_html(path.read_text(encoding="utf-8"), policy)


def iter_html_paths(paths: list[str | Path]) -> list[Path]:
    """把命令行路径参数展开为 HTML 文件列表（目录递归 ``*.html``）。"""
    files: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            files.extend(sorted(path.rglob("*.html")))
        elif path.exists():
            files.append(path)
        else:
            raise FileNotFoundError(f"HTML material path not found: {path}")
    # 去重并保持顺序
    seen: set[Path] = set()
    unique: list[Path] = []
    for path in files:
        resolved = path.resolve()
        if resolved not in seen:
            seen.add(resolved)
            unique.append(path)
    return unique


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit offline published HTML: risky targets must not be clickable."
    )
    parser.add_argument(
        "paths", nargs="+", help="HTML file(s) or directory(ies) to audit"
    )
    args = parser.parse_args(argv)

    try:
        html_files = iter_html_paths(args.paths)
    except FileNotFoundError as exc:
        print(f"auditor: {exc}", file=sys.stderr)
        return 2

    total_links = 0
    total_violations = 0
    for html_path in html_files:
        report = audit_file(html_path)
        total_links += len(report.links)
        total_violations += len(report.violations)
        if report.ok and not report.links_inside_code():
            print(
                f"PASS  {html_path}: {len(report.links)} clickable link(s), policy clean"
            )
        else:
            print(f"FAIL  {html_path}: {len(report.links)} clickable link(s)")
            for violation in report.violations:
                print("  POLICY VIOLATION " + violation.describe())
            for code_link in report.links_inside_code():
                print(
                    "  CODE-NAVIGATION VIOLATION "
                    f"href={code_link.href!r} text={code_link.inner_text!r}"
                )

    if total_violations or any(
        audit_file(path).links_inside_code() for path in html_files
    ):
        print(
            f"AUDIT FAILED: {total_violations} risky clickable target(s); "
            "policy ineffective.",
            file=sys.stderr,
        )
        return 1

    print(f"AUDIT OK: {len(html_files)} HTML file(s), {total_links} link(s) checked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
