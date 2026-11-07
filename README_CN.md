# agent-scan · 中文说明

[English README](README.md) · agent 生态的静态扫描器 + 实时 MCP 探测（JS / Node）。

**一句话**：给 AI agent 生态补上它一直没有的那个 `npm audit`：
MCP 服务器、Agent Skills、`AGENTS.md` 规则文件、agent 工具代码，一次扫完。

## 为什么存在

攻击类型已经在真实事件里反复出现：恶意 skill 列表用 base64 和零宽 Unicode 夹带
指令，`curl | bash` 引导行被 agent 原样执行，`npx` 拉未固定版本的包，
MCP 工具代码里一个 `execSync` 就离 SSH 私钥只有一步。

这些输入散落在不同文件类型里：`.mcp.json` / `claude_desktop_config.json`、
`**/SKILL.md`、`AGENTS.md`、以及 MCP server 的 JS 源码。逐个手看不可复现，
也进不了 CI。agent-scan 把它们统一成一张 finding 表。

## 三步跑通

```bash
# 1) 直接跑（Node 18+，不需要 clone）
npx @yoshine2007/agent-scan path/to/repo

# 2) 扫仓库自带的样例
node bin/agent-scan.js examples --fail-on none

# 3) 实时探测一个 MCP 服务器的工具面，并保存快照做下次 diff
agent-scan probe npx -y weather-mcp@1.2.3
agent-scan probe --save npx -y weather-mcp@1.2.3
agent-scan probe --format json node server.js
```

配置用 `.agent-scan.json`（也接受同名 JSON 变体），完整参数见 `agent-scan --help`。

## 覆盖的攻击面

| 组 | 看什么 | 典型 finding |
|---|---|---|
| **M — MCP 配置** | `.mcp.json`、`claude_desktop_config.json`、任意 `mcp*.json` | 未固定版本的 `npx`、配置里内联 `bash -c`、明文 `http://`、env/headers 里的活密钥、`autoApprove` 全放行、通配资源范围 `*`、全局写权限 |
| **S — Skills** | `**/SKILL.md` | 隐藏 Unicode / base64 载荷、提示注入、外发指令 |
| **A — 规则文件** | `AGENTS.md` / `CLAUDE.md` / `.cursorrules` | 越权指令、工具滥用引导 |
| **T — 工具代码** | MCP server 的 JS 源码 | `execSync` 拼接用户输入、命令注入 |

`probe` 是**实时**路径：真的起一次服务器、抓工具清单、做工具投毒检测；
`--save` 会存快照并与上次对比。`--format json` 给机器读。

## 输出与门禁

默认人可读表格（带级别与规则 ID），`--fail-on` 控制退出码，
`--format json` 输出结构化结果。CI 里建议固定版本、固定 `--fail-on high`，
避免新规则上线当天把整个流水线染红。

## 已知边界

- `probe` 会启动目标服务器，只读探测、但确实执行了第三方代码；
- 静态部分不执行 skill 里的脚本，自然语言越权靠特征规则识别，会有漏报；
- Windows 与 POSIX 下路径分隔符处理不同，配置里的路径请用相对形式。

贡献见 [CONTRIBUTING.md](CONTRIBUTING.md)，安全问题见 [SECURITY.md](SECURITY.md)。MIT。
