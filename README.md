# LLM 漏洞检测可复现评测

用**真实 LLM API** 在 NIST Juliet 基准上做漏洞检测的对照实验，复现三篇代表性论文的方法，并做它们都没做的**提示词工程公平对比**。零第三方依赖（仅 Python 3 标准库），所有结果来自真实调用、可断点续跑、可完整复现。

## 它做什么

1. **真实数据集**：从 NIST Juliet Test Suite C/C++ 1.3 抽取 5 类 CWE 的真实 `bad()`/`good()` 函数对（52 个函数，26 有漏洞 + 26 安全），经脱敏处理。
2. **公平对比**：5 种提示词策略（zero-shot / 角色专家 / few-shot / 思维链 / CWE 引导）× 2 个模型（qwen-plus / qwen-turbo），统一答案契约（VULNERABLE / SAFE）。
3. **真实指标**：Accuracy / Precision / Recall / F1 + 函数对一致性分析，量化"多数类偏置"。
4. **完整可复现**：磁盘缓存、断点续跑、原始输出留存，报告由真实数据生成。

## 实测结果（qwen-plus，52 样本，真实 API 调用）

| 策略 | Acc | Precision | Recall | F1 | 函数对一致率 |
| --- | --- | --- | --- | --- | --- |
| zero_shot | 50.0% | 50.0% | 76.9% | 60.6% | 0.0% |
| role_expert | 51.9% | 51.2% | 80.8% | 62.7% | 3.9% |
| few_shot | 51.9% | 51.2% | 80.8% | 62.7% | 3.9% |
| **chain_of_thought** | **65.4%** | **65.4%** | **65.4%** | **65.4%** | **50.0%** |
| cwe_guided | 50.0% | 50.0% | 76.9% | 60.6% | 0.0% |

**核心发现**：裸分类提示下模型靠"全猜有漏洞"把 recall 刷到 77–81%，但 precision 仅 50%、函数对一致率接近 0——完美复现论文 C 的「多数类偏置」。只有 CoT 达到 50% 一致率，体现真正的区分能力。分 CWE 看，栈/堆溢出 CoT 达 100% F1，命令注入仅 15.4%。详见 [`results/REPORT.md`](results/REPORT.md)。

## 复现的论文

| 论文 | 复现部分 |
| --- | --- |
| VulBench (arXiv:2311.12420) | 函数级二分类、分 CWE 分析、单 token 答案契约 |
| Understanding LLM Effectiveness (arXiv:2311.16169) | Juliet 预处理（拆函数、去注释、标识符匿名化）、CWE 子集 |
| From Lab to Reality (arXiv:2512.10485) | 函数对一致性分析、用 F1 暴露多数类偏置 |

详见 [`docs/PAPERS.md`](docs/PAPERS.md)，含诚实的方法偏离与局限说明。

## 快速开始

```bash
# 1. 配置 API Key（通义千问，DashScope OpenAI 兼容接口）
export DASHSCOPE_API_KEY=sk-xxxxxxxx

# 2. 全量评测（数据集、文件名清单已随仓库提供，无需联网抓数据）
python run_eval.py --models qwen-plus qwen-turbo --limit 52 --workers 12

# 3. 生成报告
python -m src.report

# 结果：results/metrics.json、results/REPORT.md、results/raw_*.json
```

## 从零重建数据集（可选）

数据集 `data/benchmark.jsonl` 已随仓库提交。如需从头重建：

```bash
# 文件名清单来自 GitHub contents API（已固化在 data/cwe_names.json）
python tools/fetch_from_names.py     # CDN 下载原始 C 文件 -> data/juliet_raw/
python tools/build_dataset.py        # 提取并脱敏函数 -> data/benchmark.jsonl
```

数据源：NIST Juliet Test Suite C/C++ 1.3（public domain / CC0），经公开镜像 `arichardson/juliet-test-suite-c` 获取。

## 目录结构

```
.
├── data/
│   ├── benchmark.jsonl          # 带标签的函数级 benchmark（52 条）
│   ├── cwe_names.json           # Juliet 文件名清单（固化，免 API 调用）
│   └── juliet_raw/              # 原始 C 文件（26 个）
├── src/
│   ├── prompts.py               # 5 种提示词策略 + 答案解析
│   ├── metrics.py               # 指标 + 函数对一致性
│   ├── client.py                # DashScope 客户端（缓存/重试）
│   └── report.py                # 报告生成
├── tools/
│   ├── fetch_from_names.py      # CDN 下载
│   ├── build_dataset.py         # 函数提取与脱敏
│   └── fetch_juliet.py          # API 列目录（重建文件名清单用）
├── results/                     # 真实评测结果
├── tests/                       # 单元测试
└── run_eval.py                  # 评测入口
```

## 关键实现细节

- **反标签泄漏**：`build_dataset.py` 把 `CWE121_..._bad()` 等标识符统一改为 `processData()`，避免模型从函数名猜答案（复现论文 B 的匿名化步骤）。
- **答案契约统一**：所有策略最终都归约为单个 `VULNERABLE`/`SAFE` token，唯一变量是提示词框架，保证对比公平。
- **多数类偏置检测**：`paired_consistency` 检查每对 bad()/good() 是否被同时判为同一类——若一致率低，说明模型只是在"全猜有漏洞"或"全猜安全"，而非真正理解代码。
- **缓存与幂等**：每次调用按 (model, temperature, messages) 哈希缓存，重复运行零成本；结果可断点续跑。

## 诚实边界

- 绝对指标受合成数据模板影响，**不可与论文数字直接比较**；可复现的是方法、流程和相对趋势。
- 函数级检测缺少跨函数上下文，真实项目漏洞通常涉及更复杂的调用链。
- 本仓库聚焦提示词工程，未做微调（成本与可复现性考量）。

## 测试

```bash
python -m unittest discover -s tests -v
```

## 作品集导航

本项目是安全求职作品集的一部分，其余项目按能力链条组织：

- **[cve-labs](https://github.com/tieqianhao/cve-labs)** — 四个校招高频 CVE 的真实复现（Shiro-550 / Log4Shell / Fastjson / Spring4Shell），Docker 靶标 + 手写利用 + 检测规则
- **[mini-vulnscan](https://github.com/tieqianhao/mini-vulnscan)** — 零依赖 Web 漏洞扫描器：同源爬虫 + 指纹 + SQLi/XSS 探测 + 目录爆破
- **[pentest-report-generator](https://github.com/tieqianhao/pentest-report-generator)** — 渗透报告生成器：一份 Markdown 渲染出企业级 HTML / DOCX / PDF 交付件
- **[sec-interview-bank](https://github.com/tieqianhao/sec-interview-bank)** — 300 题安全岗面试题库，每题含答案 / 追问链 / 踩坑点

完整作品集、求职方向与技术主线见 [GitHub 主页](https://github.com/tieqianhao)。
