# Bleach 白名单与自定义后处理器的安全边界分析

- 对象版本：Bleach 6.4.0（`bleach/__init__.py:14-16`，发布日期 2026-06-05；`SECURITY.md` 声明项目已停止维护）
- 分析范围：`bleach.clean` / `bleach.sanitizer.Cleaner` 的清洗流水线、白名单（tags / attributes / protocols / css）执行点，以及通过 `Cleaner(filters=[...])` 挂载的自定义后处理器
- 结论可信度约定：每条陈述标注 **【代码事实】**（可由仓库源码或可复现实验直接验证）或 **【推断】**（基于代码事实的工程判断，无法仅从源码证明）
- 验证实验脚本与本文档分离，存放于 `/tmp/bleach_audit_probe/`，未修改仓库任何文件；测试基线 `pytest tests/test_clean.py` = 258 passed, 3 xfailed

---

## 1. 执行流水线与组件边界

### 1.1 数据流（一次 `Cleaner.clean(text)` 调用）

```
文本输入
  │
  ▼
BleachHTMLParser.parseFragment()                 bleach/html5lib_shim.py:523-564
  └─ BleachHTMLTokenizer（第一道关口，见 §2.2）  bleach/html5lib_shim.py:307-521
  │
  ▼ etree DOM
html5lib TreeWalker（etree）                      sanitizer.py:138
  │
  ▼ token 流
BleachSanitizerFilter（第二道关口，核心白名单）   sanitizer.py:252-639
  │  ├─ 标签白名单 allowed_tags
  │  ├─ 属性白名单 attr_filter（callable/list/dict）
  │  ├─ URI 协议白名单 sanitize_uri_value()
  │  ├─ SVG 引用 / 本地 href 限制
  │  ├─ style 属性 → CSSSanitizer（可选）
  │  └─ 注释、不可见字符、实体处理
  │
  ▼ 已清洗 token 流   ← ★ 审计边界（本文 §4 的插桩点）
  │
自定义 filters[0] → filters[1] → …              sanitizer.py:202-204
  │  （html5lib Filter，可任意增删改 token，无第二轮白名单校验）
  ▼
BleachHTMLSerializer.render()                    html5lib_shim.py:715-789
  │  sanitize=False（sanitizer.py:147）：只做转义/序列化，不做白名单过滤
  ▼
最终 HTML 字符串
```

### 1.2 各组件职责一览

| 组件 | 输入 | 输出 | 安全职责 | 是否执行白名单 |
|---|---|---|---|---|
| `BleachHTMLParser` / `BleachHTMLTokenizer` | 原始字符串 | DOM | 非白名单标签在词法层转为 Characters（转义）或直接丢弃（strip）；畸形标签修正 | 是，按 `parser.tags`（`html5lib_shim.py:478-517`） |
| `BleachSanitizerFilter` | token 流 | 已清洗 token 流 | 标签/属性/协议/CSS 白名单的权威执行点 | 是（`sanitizer.py:371-601`） |
| 自定义 `filters` | 已清洗 token 流 | 任意 token 流 | 无内置安全职责；文档明确要求使用者自行保证安全（见 §3.2） | **否** |
| `BleachHTMLSerializer` | token 流 | 字符串 | HTML 转义、属性值强制加引号、实体处理 | **否**（构造时 `sanitize=False`） |

**【代码事实】** 自定义 filter 的挂载位置在 `Cleaner.clean()` 中写死：先实例化 `BleachSanitizerFilter`，再用循环把 `self.filters` 逐个包在其外层（`sanitizer.py:192-206`）。因此自定义后处理器**只能看到已经过白名单裁决的 token 流**，且它产出的任何新 token 不会再经过 `BleachSanitizerFilter`。

**【代码事实】** 序列化器不承担过滤职责。`Cleaner` 构造 `BleachHTMLSerializer` 时显式传入 `sanitize=False`（`sanitizer.py:139-150`）；vendored html5lib 中该开关为 `True` 时才会额外挂一层 `html5lib.filters.sanitizer.Filter`（`bleach/_vendor/html5lib/serializer.py:258-259`），Bleach 路径不会触发。

---

## 2. 白名单仍提供哪些安全保证

### 2.1 白名单的配置面（默认值，`sanitizer.py:12-38`）

- `ALLOWED_TAGS`：`a, abbr, acronym, b, blockquote, code, em, i, li, ol, strong, ul`（frozenset）
- `ALLOWED_ATTRIBUTES`：仅 `a` 的 `href/title`、`abbr/acronym` 的 `title`
- `ALLOWED_PROTOCOLS`：`http, https, mailto`
- CSS：默认无 `CSSSanitizer`；允许 `style` 属性但未配置 css_sanitizer 时，值被清空为 `""`（`sanitizer.py:584-594`）并发出 `NoCssSanitizerWarning`（`sanitizer.py:152-169`）

### 2.2 保证清单（在 token 流离开 `BleachSanitizerFilter` 的那一刻成立）

以下均为 **【代码事实】**，括注源码位置，并经 `/tmp/bleach_audit_probe/probe.py` 运行验证：

1. **标签双重门控。** 非白名单标签在词法器 `emitCurrentToken()` 中即被改写：`strip=False` 时转为携带原始标签文本的 `Characters` token（最终被转义为 `&lt;...&gt;`），`strip=True` 时丢弃（块级元素替换为换行）（`html5lib_shim.py:478-517`）。`BleachSanitizerFilter.sanitize_token()` 对漏网的标签 token 再做一次 `name in allowed_tags` 判定，不在白名单则 strip 或 `disallowed_token()` 转义（`sanitizer.py:387-396, 603-639`）。
   - 实验：输入 `<script>alert(1)</script>`，后处理器观察到的第一个 token 是 `{'type': 'Characters', 'data': '<script>alert(1)</script>'}`，流中不存在任何名为 `script` 的标签 token；最终输出 `&lt;script&gt;alert(1)&lt;/script&gt;`。
2. **属性白名单。** 允许标签上的属性逐个过 `attr_filter`（由 `attribute_filter_factory` 按 callable / dict / list 生成，`sanitizer.py:209-249`），未命中即 `continue` 丢弃（`sanitizer.py:551-552`）。
   - 实验：`<b onclick="evil()" href="javascript:x">` 清洗后 `b` 的 `data` 为空 dict，`onclick` 与 `href` 均不存在。
3. **URI 协议白名单。** 列入 `attr_val_is_uri` 的属性值先做实体转换、去空白/控制字符/非 ASCII、小写化，再用 urlparse 判定 scheme；scheme 不在 `allowed_protocols` 且不满足锚点/无协议默认规则的，整个属性被丢弃（`sanitizer.py:475-532, 556-560`）。
4. **CSS 白名单（可选启用）。** `style` 属性值交给注入的 `css_sanitizer.sanitize_css()`；未注入则置空（`sanitizer.py:584-594`）。CSS 属性白名单定义在 `css_sanitizer.py:4-56`。
5. **注释默认剥离。** `strip_html_comments=True` 时 Comment token 直接返回 `None`（`sanitizer.py:398-406`）；设为 `False` 时注释内容先经 HTML 转义再保留。
6. **不可见字符替换。** Characters 中 U+0000–U+001F（除 tab/LF/CR）统一替换为 `?`（`sanitizer.py:41-50, 434`）。
7. **输出序列化硬化。** 属性值强制引号、`escape_lt_in_attrs=True`、不省略可选标签、保留实体（`sanitizer.py:139-150`；`html5lib_shim.py:715-789`）。这一层对所有 token（包括后处理器新造的 token）都生效——但它只保证**语法转义**，不保证**元素/属性语义安全**。

### 2.3 保证的适用边界

**【代码事实】** 上述 1–6 只约束**进入** `BleachSanitizerFilter` 的 token。自定义 filter 位于其后（`sanitizer.py:202-204`），其输出直接进序列化器，中间没有任何白名单复查。

**【代码事实】（可复现）** 后处理器可以破坏全部元素/属性级保证，且序列化器不会拦截：

- 注入非白名单标签：实验中的 `ScriptInjectorFilter` 输出含字面量 `<script>alert(1)</script>` 的最终字符串（`"<script>" in out == True`）。
- 给白名单标签追加非白名单属性：`AttrInjector` 给 `a` 加 `onclick="alert(2)"`，最终输出 `<a href="..." onclick="alert(2)">x</a>`（`"onclick" in out == True`）。
- 同理，后处理器也可改写已通过协议检查的 `href` 值、绕过 `CSSSanitizer` 直接写 `style`、或撤销注释剥离。

**【推断】** Bleach 团队知晓并接受这一边界：文档在 filters 章节明确警告 "Filters change the output of cleaning. Make sure that whatever changes the filter is applying maintain the safety guarantees of the output."（`docs/clean.rst:400-403`），`Cleaner.__init__` 的 docstring 也有同样警告（`sanitizer.py:115-118`）。这说明设计意图是：**白名单保证止于 `BleachSanitizerFilter` 的输出边界，后处理器的安全性是调用方的责任**。

### 2.4 即使加了后处理器，仍然无条件成立的保证

**【代码事实】** 以下保证不依赖后处理器是否守规矩：

- 对**未经后处理器修改的 token**，§2.2 的 1–6 全部保留——后处理器默认是透传的，不主动改动即不削弱。
- 最终字符串的 HTML 语法转义由 `BleachHTMLSerializer` 统一执行（属性引号、`<`/`>`/`&` 转义、实体处理），对后处理器新增 token 同样适用。但请注意：转义只能防止"标签结构被意外解析"，对后处理器**有意构造的合法标签**（如实验里的 `<script>`、`onclick`）无能为力。
- 上游解析保证（HTML5 解析算法处理畸形/未闭合标签、实体不被词法器吞掉）发生在白名单之前，不受后处理器影响。

**【推断】** 因此审阅者可采用的信任模型是：**信任边界 = `BleachSanitizerFilter` 的输出口**。该口之前由 Bleach 白名单负责；该口之后的一切差异都应归因于自定义后处理器，并需独立审计。

---

## 3. 后处理器的能力与责任边界

### 3.1 技术能力

**【代码事实】** 自定义 filter 继承 `bleach.html5lib_shim.Filter`（即 vendored html5lib `filters/base.py:Filter`，仅约定 `__iter__` 协议）。它对 token 流拥有完全读写权：

- 可读取每个 token 的 `type / name / data`（属性 dict 的键是 `(namespace, name)` 元组）；
- 可修改、丢弃任意 token，也可凭空 `yield` 新的 StartTag/EndTag/Characters/Comment token；
- 多个 filter 按列表顺序嵌套（`sanitizer.py:203-204`），后一个能看到前一个的全部输出；
- 框架不校验 filter 产出 token 的标签名、属性名或协议。

仓库自带的 `LinkifyFilter`（`bleach/linkifier.py:191-629`）就是一个"良性但高权限"的例子：它会在字符数据中新建 `a` 标签（`linkifier.py:326-331, 446-452`），其安全性依赖回调链 `apply_callbacks`（`linkifier.py:241-259`）而非白名单。

### 3.2 文档化的责任划分

**【代码事实】**

- `docs/clean.rst:361-405`：filters 在 `BleachSanitizerFilter` **之后**运行，"lets you add data, drop data and change data"，并附安全警告。
- `docs/goals.rst`：Bleach 的核心目标是对**不可信用户输入**做白名单清洗；"Make malicious content look pretty or sane-looking is not [a goal] ... you should pass it through Bleach to make it safe and then do your own transform afterwards"——即官方预期的使用模式正是"先 Bleach 安全化，再做自己的变换"，变换的安全自负。
- `SECURITY.md`：项目自 2026-06-05 起停止维护，不再发布安全修复。**【推断】** 这意味着后处理器引入的问题不会有上游修复路径，审计与回归测试必须由使用方自持。

### 3.3 边界示意

| 问题 | 谁负责 | 依据 |
|---|---|---|
| 原始输入中的 `<script>`、事件属性、`javascript:` 协议被消除 | Bleach 白名单 | 【代码事实】§2.2 |
| 后处理器透传时输出保持安全 | Bleach（透传不改变 token） | 【代码事实】 |
| 后处理器新增/改写的标签与属性是否安全 | **使用方** | 【代码事实】无二次校验 + 【推断】文档警告 |
| 输出在非 HTML 上下文（属性值、JS、JSON 等）中的安全 | 使用方 | 【代码事实】`docs/clean.rst:17-44`、`docs/goals.rst` 非目标章节 |
| 后处理器自身代码漏洞的修复 | 使用方（上游已停维） | 【代码事实】`SECURITY.md` |

---

## 4. 可验证的审计方案：只记录放行元素

### 4.1 设计原则

1. **插桩在信任边界上**：审计 filter 必须是 `filters` 列表的第一个，直接消费 `BleachSanitizerFilter` 的输出，位于任何业务后处理器之前（挂载顺序由 `sanitizer.py:202-204` 的循环保证）。
2. **只记放行（allow），不记拒绝**：在该位置，非白名单标签早已不是标签 token（§2.2 第 1 条），因此天然只能观察到白名单放行的 `StartTag`/`EmptyTag`；拒绝事件不产生标签 token，无需也无法在此记录，避免把恶意载荷原文写入审计日志。
3. **只读**：审计 filter 必须逐 token 透传、不修改任何 token，保证审计行为本身不改变清洗结果（可用"挂/不挂审计 filter 的输出字节级一致"测试验证）。
4. **记录可独立复核**：日志只含结构化的裁决事实（文档 ID、标签名、存活属性名），不含属性值与原文，降低日志本身的敏感面；复核用独立解析器重走最终输出做差分。

### 4.2 参考实现（原型已在 `/tmp/bleach_audit_probe/audit_proto.py` 验证）

```python
from bleach.html5lib_shim import Filter

class AllowDecisionAuditFilter(Filter):
    """在白名单边界上只读记录被放行的元素。"""

    def __init__(self, source, sink, document_id):
        Filter.__init__(self, source)
        self.sink = sink            # 外部日志收集器（list / 队列 / 审计写入端）
        self.document_id = document_id

    def __iter__(self):
        for token in Filter.__iter__(self):
            if token.get("type") in ("StartTag", "EmptyTag"):
                attrs = token.get("data") or {}
                self.sink.append({
                    "doc": self.document_id,
                    "token": token["type"],
                    "tag": token["name"],
                    "attrs": sorted(
                        (f"{ns}:{name}" if ns else name)
                        for (ns, name) in attrs.keys()
                    ),
                })
            yield token             # 关键：原样透传，零修改

# 挂载：审计 filter 必须排在业务后处理器之前
cleaner = Cleaner(
    tags=..., attributes=..., protocols=...,
    filters=[
        lambda source: AllowDecisionAuditFilter(source, sink, doc_id),
        MyBusinessPostProcessor,   # 自定义后处理器
    ],
)
```

### 4.3 审计记录形态（原型实测输出）

输入 `<p class="x">...<a href="..." title="t" onclick="x()">...</p><script>bad()</script>` 产生的记录：

```json
[
  {"doc": "doc-1", "token": "StartTag", "tag": "p", "attrs": ["class"]},
  {"doc": "doc-1", "token": "StartTag", "tag": "b", "attrs": []},
  {"doc": "doc-1", "token": "StartTag", "tag": "a", "attrs": ["href", "title"]}
]
```

注意 `onclick` 不出现在记录里（已被白名单丢弃），`script` 也不出现（在词法层已转为 Characters）——"只记录放行元素"由流水线结构自然保证，而非靠过滤逻辑。

### 4.4 可验证性：三条可自动化检验的不变量

**【代码事实】（原型已跑通）** 审计方案的验证不依赖人工读日志，而是建立差分检验：

1. **来源不变量（无未授权元素）。** 用独立的 `BleachHTMLParser(tags=None)` 重新解析**最终序列化字符串**，提取其中全部标签名集合 `final_tags`；与审计记录中的 `audited_tags` 差分：
   - `final_tags - audited_tags` 必须为空集。非空即证明后处理器引入了未经白名单放行的元素（原型中 `TagInjector` 注入 `iframe` 被该检查捕获，断言失败并输出 `UNVERIFIABLE OUTPUT: {'iframe'} not in audit log`）。
   - `audited_tags - final_tags` 表示被后处理器移除的放行元素，属允许行为但应留痕审阅。
2. **属性级不变量。** 对最终输出中每个元素，其属性名集合必须是审计记录中该元素 `attrs` 的子集（后处理器追加属性即被发现；原型中的 `onclick` 注入可由同一机制检出）。
3. **无干扰不变量。** 同一输入分别在挂载/不挂载 `AllowDecisionAuditFilter` 时清洗，两次最终字符串必须完全相等，证明审计 filter 只读、无副作用。

建议把这三条做成 CI 中的属性测试（property test），并对每个发布文档保存：`document_id → 审计记录 + 最终输出哈希`，使事后审阅可以重放复核。

### 4.5 方案的局限（如实声明）

- **【推断】** 审计 filter 与业务后处理器同进程、同信任域，只能抵御"失误型偏离"和留痕，无法抵御恶意后处理器故意篡改审计 sink；若存在该威胁模型，需进程外收集或对审计记录做仅追加（append-only）/签名存储。
- **【代码事实】** 审计点看不到被拒绝的内容（拒绝在更早的词法/清洗层发生且不产生标签 token）。本方案目标是"放行审计"而非"拦截审计"；如需统计被剥离的标签种类，应在 `BleachSanitizerFilter.sanitize_token()` 一侧另行插桩，而不是复用本 filter。
- **【推断】** 属性值不入库意味着无法事后追查"某个放行 `href` 当时指向哪里"。这是隐私/日志体量与追溯能力的权衡；若需要，可只存值的哈希而非明文。
- **【代码事实】** 该方案不改变 §2.3 的根本边界：它能**发现**后处理器越界，但不能**阻止**越界。需要强阻止时，正确做法是在所有后处理器之后再跑一次独立 `bleach.clean`（二次清洗），代价是两次解析与潜在的双重转义，需用测试确认幂等性（仓库已有 `test_clean_idempotent`，`tests/test_clean.py:26`）。

---

## 5. 事实与推断汇总

### 5.1 代码事实（可直接由源码/实验复核）

| # | 事实 | 主要证据 |
|---|---|---|
| F1 | 自定义 filters 位于 `BleachSanitizerFilter` 之后、序列化器之前，顺序嵌套 | `sanitizer.py:192-206` |
| F2 | 非白名单标签在词法器即被转 Characters 或丢弃，清洗 filter 内还有二次标签判定 | `html5lib_shim.py:478-517`；`sanitizer.py:387-396` |
| F3 | 属性按 attr_filter 白名单逐个丢弃；URI 属性过协议白名单；style 走 CSSSanitizer 或置空 | `sanitizer.py:534-601, 475-532` |
| F4 | 序列化器 `sanitize=False`，只转义不过滤 | `sanitizer.py:139-150`；`_vendor/html5lib/serializer.py:258-259` |
| F5 | 后处理器可注入任意标签/属性且直达最终输出，无二次白名单 | 探针实验：`<script>`、`onclick` 均原样出现在输出 |
| F6 | 审计 filter 在边界位置只能观察到放行的标签 token，拒绝内容不产生标签 token | 原型 `audit_proto.py` 实测记录 |
| F7 | 最终输出重解析后与审计记录差分，可检出后处理器注入的 `iframe` 等未授权元素 | 原型断言实测 |
| F8 | 官方文档警告 filter 使用者须自行维持输出安全；项目已停止维护 | `docs/clean.rst:400-403`；`SECURITY.md` |
| F9 | 默认白名单的具体取值（12 标签、3 协议、极小属性集） | `sanitizer.py:12-38` |
| F10 | 测试基线：258 passed, 3 xfailed | 本地 `pytest tests/test_clean.py` |

### 5.2 推断（基于事实的工程判断，非源码直接陈述）

| # | 推断 | 所依赖的事实 |
|---|---|---|
| I1 | 设计意图是"白名单保证止于清洗 filter 输出口，之后责任归调用方" | F1 + F8 的文档措辞 |
| I2 | 合理信任模型应把信任边界划在 `BleachSanitizerFilter` 输出口 | F1–F5 |
| I3 | 同进程审计无法对抗恶意后处理器，只能防失误并留痕 | F5（filter 权限无约束） |
| I4 | 停维状态下，后处理器相关缺陷无上游修复路径，使用方须自持回归测试 | F8 |
| I5 | 需要强阻止而非仅发现时，应在后处理器之后追加第二次独立清洗 | F4 + F5；幂等性可参考既有测试 |
| I6 | 审计日志不存属性值明文是合理的隐私/追溯权衡 | F6（记录结构可裁剪） |

---

## 附：复现方式

```bash
# 环境说明：webencodings 位于 user-site，python -I 下需显式加入该可信路径
python3 -I /tmp/bleach_audit_probe/probe.py        # §2–§3 的边界探针
python3 -I /tmp/bleach_audit_probe/audit_proto.py  # §4 的审计 filter 与差分验证
python3 -m pytest tests/test_clean.py -q           # 基线：258 passed, 3 xfailed
```
