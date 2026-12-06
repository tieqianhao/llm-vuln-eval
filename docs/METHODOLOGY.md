# 方法学：从 Juliet 文件到可比指标

## 1. 数据集构建（tools/build_dataset.py）

Juliet 的每个 C 文件把漏洞版与非漏洞版放在同一文件中：

```c
void CWE121_..._connect_socket_01_bad() { ... }        /* 有漏洞 */
static void goodG2B() { ... }                          /* 安全 */
```

处理步骤：

1. **去注释**：`strip_comments()` 移除 `/* */` 与 `//`，避免注释里的 `POTENTIAL FLAW` 直接泄漏标签。
2. **函数抽取**：`extract_functions()` 用花括号配对提取每个顶层函数的完整文本。
3. **标签判定**：函数名含 `bad` → 标签 1（漏洞）；含 `good` → 标签 0（安全）。
4. **匿名化**：`anonymize()` 把所有 `CWE\d+_..._bad/good` 标识符统一替换为 `processData()`，并把残留的 `CWE\d+` 改为 `ISSUE`。这一步复现论文 B 的反泄漏预处理。
5. **配对**：同一源文件的 bad/good 共享 `source_file` 字段，用于后续一致性分析。

结果：`data/benchmark.jsonl`，每条记录 `{id, cwe, label, code, source_file}`。

## 2. 提示词策略（src/prompts.py）

| 策略 | 框架 | 目的 |
| --- | --- | --- |
| zero_shot | 直接给代码 + 任务 | 基线 |
| role_expert | system 设定资深安全工程师 | 测角色提示的影响 |
| few_shot | 两个 VULNERABLE/SAFE 示例 | 测上下文学习 |
| chain_of_thought | 要求逐步推理后给 ANSWER | 测推理链（max_tokens=1500） |
| cwe_guided | system 列出目标 CWE 清单 | 测引导先验 |

**公平性保证**：所有策略的答案契约相同——最终归约为单个 `VULNERABLE`/`SAFE`，解析逻辑统一（src/prompts.py::parse_answer）。唯一变量是提示词框架。

## 3. 指标（src/metrics.py）

- **Accuracy / Precision / Recall / F1**：标准二分类指标。无法解析的输出计为该样本的错误类（`invalid` 单独统计）。
- **函数对一致性（pair consistency）**：复现论文 C。对每对 bad()/good()：
  - 都判对（bad=VULNERABLE, good=SAFE）→ `both_correct`
  - 都判 VULNERABLE → `both_flagged`（无区分力）
  - 都判 SAFE → `both_clean`（无区分力）
  - 其余 → `inverted_or_split`
  
  一致率 = both_correct / 配对数。低一致率说明模型靠"全猜一类"刷 accuracy。

## 4. 可复现性

- **缓存**：每次调用按 (model, temperature, max_tokens, messages) 哈希存盘，重复运行零成本。
- **确定性**：temperature=0，数据集与文件名清单固化在仓库，无需联网抓取。
- **原始输出**：`results/raw_<model>_<strategy>.json` 保存每个样本的完整模型输出，可审计。
- **真实调用**：所有指标来自 DashScope 真实 API，非估算或编造。

## 5. 已知坑与实测记录

1. **CoT 截断**：初次运行 CoT 用 max_tokens=512，17/52 个输出在推理中途被切断、没走到 `ANSWER:` 行。修复：CoT 策略 max_tokens 提到 1500，并把 max_tokens 纳入缓存 key。
2. **429 限流**：qwen-turbo 在并发 12 时全部返回 429。修复：并发降到 3，客户端对 429 做指数退避并尊重 Retry-After。
3. **CDN vs API**：git clone 被代理 502 拦截、GitHub contents API 偶发 26 秒延迟与限流；最终方案是一次性固化文件名清单，之后全部走 jsDelivr CDN 下载原始文件。
