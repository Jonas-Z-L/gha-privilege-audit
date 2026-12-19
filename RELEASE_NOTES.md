v1.0.0 — 首次发布

- 落地 `gha_audit.py`：脚本（7 类检查 + 逐条修复说明）
- 覆盖的坑：让 AI 写一条 GitHub Actions，它给的 YAML 能跑：用 pull_request_target 好给 PR 留言，permissions 干脆不写，actions/checkout 拉 PR 的 head.sha 再跑测试。功能都对，但任何陌生人提个 PR 就能在你的仓库里执行代码，还能把 secrets 打出来。
- 用法与边界见 README。
