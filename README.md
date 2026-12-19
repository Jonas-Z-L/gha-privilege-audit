# AI 生成的 CI 权限全开

**30 秒查出 AI 那条 workflow 有没有把写权限和 secrets 交给陌生人提的 PR。**

## 你会遇到的情况

让 AI 写一条 GitHub Actions，它给的 YAML 能跑：用 pull_request_target 好给 PR 留言，permissions 干脆不写，actions/checkout 拉 PR 的 head.sha 再跑测试。功能都对，但任何陌生人提个 PR 就能在你的仓库里执行代码，还能把 secrets 打出来。

## 为什么现成做法不够

不是模型写错，是训练数据里这套写法太常见：GitHub 官方 Copilot 加固 skill 直接写明「models routinely generate it」。Novee 扫约 3 万个高影响仓库，300+ 完全可利用，微软、谷歌、Apache、Cloudflare 在内；2026 年已出现专扫这类仓库的自动机器人，一周打进多个大项目。zizmor/CodeQL 能查，但多数人不会为 CI 单独接一个扫描器。

## 30 秒用起来

1) 在自己仓库跑 python3 gha_audit.py .github/workflows，先看 7 类检查命中哪几条
2) CRITICAL 先修：pull_request_target / workflow_run 里不要再 checkout PR head；要跑 fork 代码就拆成两个 workflow
3) 任何 ${{ github.event.* }} 塞进 run: 的，改成 env: 传参，脚本里引 "$VAR"
4) 顶上加 permissions: {}，只给需要留言的 job 加 pull-requests: write
5) 第三方 action 钉到 40 位 commit SHA；脚本挂进 CI，退出码 1 就挡合并

## 文件

- `gha_audit.py` — 脚本（7 类检查 + 逐条修复说明）

## 边界

- 只在本地跑，读代码、打印结论；除显式加 `--fix` 外不改任何文件。
- 不联网、不上传任何内容；需要联网的地方会在正文里写清楚。
- 结论以「有/没有、几处、哪一行」回答，避免看完还得自己判断。

## 适合谁

在做 github-actions, security, ci-cd 相关的事、被同一个坑坑过一次以上的人。

## English

`gha-privilege-audit` is a single-file, dependency-free checker for github-actions, security, ci-cd.
Drop it into your repo and run it before you commit: it prints the problem with file names and
line numbers, and exits non-zero, so a pre-commit hook or CI step can gate on it.

## 常见问题（误报怎么判断）

- **说权限缺失，但我明明写了**：脚本只认 workflow 顶层和 job 级的 `permissions:` 键。写 `permissions: read-all` 或 `write-all` 都会被当成"没按最小权限给"，先换成 `permissions: {}`，再给需要的 job 单独加。
- **说 `${{ }}` 注入，可那是个数字**：判定看的是来源，不是类型。只要值来自 `github.event.*`（PR 标题、分支名、commit message），提交者就能控制，一律算注入。
- **用了 pull_request_target，但我没 checkout**：只有同时出现 checkout 且 `ref` 指向 `github.event.pull_request.head.sha` 才判 CRITICAL，单独用触发方式不会报。
- **想让它顺手修**：`python3 gha_audit.py .github/workflows --fix` 只补缺失的 `permissions` 块、只打印需要钉 SHA 的 action，不改业务逻辑，改完照旧 review diff。
- **退出码**：出现 CRITICAL 或 HIGH 返回 1，只有 LOW 返回 0，所以能直接挂在 CI 或 pre-commit 上挡合并。

## 许可

MIT
