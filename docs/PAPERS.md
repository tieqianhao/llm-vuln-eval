# 复现的三篇论文与方法边界

本仓库复现三篇 LLM 漏洞检测领域的代表性工作，并做一个它们都没做好的对照：**同一批样本上、同一答案契约下、只改变提示词框架**的公平对比。

---

## 论文 A — VulBench: How Far Have We Gone in Vulnerability Detection Using LLMs

- 原文：Gao et al., Tsinghua University, arXiv:2311.12420 (2024)
- 核心结论：16 个 LLM 与 6 个深度学习/静态分析模型对比，部分 LLM 超过传统方法；同时指出数据集质量是主要瓶颈。
- 复现部分：
  - 函数级二分类（vulnerable / non-vulnerable）的评测设定；
  - 用 CWE 类别分组看模型在不同弱点上的差异；
  - 单 token 答案契约（VULNERABLE / SAFE），避免自由文本解析歧义。
- 偏离：VulBench 用 CTF/MAGMA/Devign 等人工标注数据，本仓库用 Juliet 的 good/bad 配对作为 ground truth（见"数据集与局限"）。

## 论文 B — Understanding the Effectiveness of LLMs in Detecting Security Vulnerabilities

- 原文：arXiv:2311.16169 (2023)
- 核心结论：系统比较多种预训练 LLM 在 OWASP、Juliet、CVEFixes 上的检测能力，并研究微调效果。
- 复现部分：
  - **Juliet 预处理流程**：拆分同一文件里的 bad/good 函数为独立样本、**去掉注释**、**把泄露标签的标识符匿名化**（`CWE121_..._bad` → `processData`）。这正是 `tools/build_dataset.py` 做的事。
  - Top-25 CWE 子集选择思路（本仓库取其中 6 类）。
- 偏离：原文用 2000 样本子集并做 GPT-3.5 / CodeLlama 微调；本仓库聚焦提示词工程，不做微调（成本与可复现性考量）。

## 论文 C — From Lab to Reality: A Practical Evaluation of DL Models and LLMs for Vulnerability Detection

- 原文：arXiv:2512.10485 (2025)
- 核心结论（Finding 7/8）：LLM 在整体样本上准确率高，但 F1 极低——因为**几乎把所有样本都预测为 non-vulnerable**；用 before-fix/after-fix 函数对分析发现模型难以区分修复前后的语义变化。
- 复现部分：
  - **函数对一致性分析**（`src/metrics.py::paired_consistency`）：每个 Juliet 源文件里 bad() 与 good() 构成天然配对。若模型对两者都答 VULNERABLE 或都答 SAFE，说明它并未真正区分漏洞与非漏洞；
  - 用 F1 而非仅看 accuracy，显式暴露"多数类偏置"。
- 偏离：原文用 VentiVul 真实项目 before/after 数据集；本仓库用 Juliet 合成配对，配对形式等价、但真实度较低。

---

## 数据集与局限（诚实边界）

- 数据：NIST Juliet Test Suite C/C++ 1.3（public domain，CC0），通过公开镜像 `arichardson/juliet-test-suite-c` 获取，固定取 flow variant `_01`（baseline）。
- 标签来源：Juliet 文件内 `bad()` = 有漏洞，`good*()` = 无漏洞，属于合成基准的 ground truth，不是真实 CVE。
- 已知局限（与论文一致）：
  1. 合成代码风格单一，模型可能学到模板特征而非漏洞语义；
  2. 函数级检测缺少跨函数上下文，真实漏洞常涉及多函数数据流；
  3. 匿名化不彻底时仍可能残留弱标签线索。
- 因此本仓库的绝对指标**不可与论文数字直接对比**，可复现的是**方法、流程和相对趋势**（哪个提示词更好、是否存在多数类偏置、哪些 CWE 更难）。
