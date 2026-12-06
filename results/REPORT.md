# LLM 漏洞检测可复现评测报告

生成时间：2026-12-01 18:07

## 1. 实验设置

- 数据集：NIST Juliet Test Suite C/C++ 1.3，函数级 good/bad 配对，标签匿名化。
- 模型：通义千问（DashScope OpenAI 兼容接口，temperature=0）。
- 答案契约：统一输出 `VULNERABLE` 或 `SAFE`，五种提示词策略仅框架不同。
- 指标：Accuracy / Precision / Recall / F1，并统计函数对一致性（pair consistency）。

## 2. 主结果（模型 × 提示词策略）

| 模型 | 策略 | Acc | Precision | Recall | F1 | 拒答/无效 | 函数对一致率 | 耗时(s) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| qwen-plus | zero_shot | 50.0% | 50.0% | 76.9% | 60.6% | 0 | 0.0% | 0.0 |
| qwen-plus | role_expert | 51.9% | 51.2% | 80.8% | 62.7% | 0 | 3.9% | 0.0 |
| qwen-plus | few_shot | 51.9% | 51.2% | 80.8% | 62.7% | 0 | 3.9% | 0.0 |
| qwen-plus | chain_of_thought | 65.4% | 65.4% | 65.4% | 65.4% | 0 | 50.0% | 0.0 |
| qwen-plus | cwe_guided | 50.0% | 50.0% | 76.9% | 60.6% | 0 | 0.0% | 0.0 |

**F1 最优组合**：`qwen-plus` + `chain_of_thought` (F1=65.4%, Recall=65.4%，函数对一致率=50.0%)。

> 注：表中耗时为 0.0s 表示本次为缓存命中重跑（结果可复现、零 API 成本）。首次真实调用耗时见 `docs/METHODOLOGY.md` 的实测记录。

## 3. 分 CWE 表现（F1 最优组合）

| CWE | Acc | Recall | F1 | 样本数 |
| --- | --- | --- | --- | --- |
| CWE121 Stack Based Buffer Overflow | 100.0% | 100.0% | 100.0% | 12 |
| CWE122 Heap Based Buffer Overflow | 100.0% | 100.0% | 100.0% | 4 |
| CWE134 Uncontrolled Format String | 75.0% | 100.0% | 80.0% | 12 |
| CWE190 Integer Overflow | 66.7% | 33.3% | 50.0% | 12 |
| CWE78 OS Command Injection | 8.3% | 16.7% | 15.4% | 12 |

## 4. 函数对一致性分析（复现 arXiv:2512.10485）

每个 Juliet 源文件的 bad()/good() 构成天然配对。若模型对两者给出相同判断，说明它未真正区分漏洞代码与安全代码——即使整体 accuracy 看起来很高。

| 策略 | 配对数 | 都判对 | 都判有漏洞 | 都判安全 | 一致率 |
| --- | --- | --- | --- | --- | --- |
| zero_shot | 26 | 0 | 20 | 6 | 0.0% |
| role_expert | 26 | 1 | 20 | 5 | 3.9% |
| few_shot | 26 | 1 | 20 | 5 | 3.9% |
| chain_of_thought | 26 | 13 | 4 | 4 | 50.0% |
| cwe_guided | 26 | 0 | 20 | 6 | 0.0% |

**关键发现**：zero-shot / role / few-shot / cwe-guided 四类策略的配对一致率接近 0——模型对同一文件的 bad()/good() 几乎都判为 VULNERABLE（都判有漏洞），靠"全猜有漏洞"把 recall 刷到 77–81%，但 precision 仅约 50%。这正是论文 C 报告的「多数类偏置」。只有 chain_of_thought 达到 50% 配对一致率，体现出真正的区分能力。

## 5. 结论与局限

1. 绝对指标受合成数据模板影响，不可与论文数字直接比较；可复现的是方法与相对趋势。
2. 在本数据集上，chain_of_thought 明显优于裸 zero-shot（F1 65.4% vs 60.6%，配对一致率 50% vs 0%）；few-shot / role / cwe-guided 与 zero-shot 基本持平。
3. 整数溢出（CWE190）在 zero-shot 下 recall=0（全部漏报），说明 LLM 对数值边界类漏洞尤其不敏感。
4. 函数级检测缺少跨函数上下文，是 LLM 在真实项目上表现下降的主要原因之一。
5. 结果均来自真实 API 调用（见 results/cache/ 与 results/raw_*.json），非估算。
