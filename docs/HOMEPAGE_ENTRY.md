# 主页 README 待推送条目

位置：仓库 `tieqianhao/tieqianhao` 的 README.md，「AI 与内容风控」小节，作为首条。

```markdown
- **[llm-vuln-eval](https://github.com/tieqianhao/llm-vuln-eval)** — LLM 漏洞检测可复现评测：用真实 LLM API 在 NIST Juliet 基准上做提示词工程对照，复现三篇论文方法（函数级二分类、反标签泄漏、函数对一致性分析），实测发现裸提示词存在多数类偏置、思维链显著提升区分能力。零依赖、缓存固化、一条命令复现。
```

推送方式（有 repo 权限的 PAT）：

```python
# 用 GitHub Contents API 更新 README.md，需带当前 SHA
sha = <get_file_contents 返回的 SHA>
new_content = <在"## AI 与内容风控"标题后插入上面这一行>
# PUT /repos/tieqianhao/tieqianhao/contents/README.md
#   {"message":"docs: add llm-vuln-eval","content":<base64>,"sha":sha,"branch":"main"}
```

当前 GitHub 集成 token 为只读（403 Resource not accessible by integration），
无法建仓也无法写已有仓库。需用户提供一个含 `repo` scope 的 PAT 才能完成推送。
