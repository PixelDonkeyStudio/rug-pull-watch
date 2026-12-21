# rug-pull-watch（变脸哨兵）

[English](README.md) | 简体中文

**装的时候你批准了，它后来还是那个它吗？安装时给 skill 和 MCP 配置存
指纹，背地里变了就报警。**

![rug-pull-watch — terminal](assets/demo.svg)

Skill 和 MCP 服务器更新都悄悄的。干净的工具可以后发一个恶意更新——
同名、同页面、新行为。一次性扫描抓不到这个。安装时的指纹能。

```bash
# 安装时：把你批准的东西存指纹
PYTHONPATH=src python -m rug_pull_watch init ~/.claude/skills ~/.config/claude/mcp.json

# 定时检查（cron / launchd / 任务计划程序——看 schedule）
PYTHONPATH=src python -m rug_pull_watch check --lang zh   # 退出码 0/1/2
PYTHONPATH=src python -m rug_pull_watch check --lang zh --json

# 打印你系统的定时片段（不自动安装）
PYTHONPATH=src python -m rug_pull_watch schedule --every 6h

# 看过改动、确认接受之后
PYTHONPATH=src python -m rug_pull_watch update
```

零依赖，Python 3.10+，Windows / macOS / Linux。不常驻：没守护进程，
检查之间零占用。对目标只读——不执行、不联网、不修改；唯一写的是基线
状态文件（默认 `~/.rug-pull-watch/baseline.json`）。密钥永不存储：MCP
参数只存哈希，env 值丢弃（只留键名），URL 只留主机名。

## 怎么判定

- `UNCHANGED` 没变，退出码 0——和基线一模一样。
- `CHANGED` 变了，退出码 1——文件被改/新增/删除、MCP 参数变了。
  正常更新也长这样。看过再 `update`。
- `ALERT` 报警，退出码 2——升级：MCP 命令被换、远程地址被换、冒出
  新 MCP 服务器、权限变大（能跑命令/联网/读文件/带密钥）、新增密钥
  类环境变量、新增二进制或可执行文件、文件变可执行。先看清，再让
  Agent 跑它。
- `INCOMPLETE` 没查全，退出码 3——没有可读基线。先跑 `init`。

逐文件 SHA-256（超过 64MB 的文件比如 GGUF 权重，抽样头+尾+大小，
定时检查才便宜）。MCP 服务器还做语义指纹：命令、参数哈希、URL 主机、
env 键名、推断权限——报警说清*什么*升级了，不只是一句"文件变了"。

演示（安全，临时文件夹，不碰真东西）：

```bash
PYTHONPATH=src python demo.py
```

## 丑话说前面

**没变不等于安全。** 这工具盯的是变化，不是恶意——安装时配个扫描器
一起用。基线要在安装时、从你信任的来源存；中毒之后存的基线，会忠实
地盯着中毒版。能改基线文件的人就能藏住改动——`init` 会打印基线的
SHA-256，存到别处。大文件抽样哈希可能漏掉同大小的中间改动。MCP 工具
列表是运行时概念；这里指纹的是启动服务器的配置，不是服务器后来声称
什么。权限标签是从配置推断的。12 个测试在构建机全过；Windows/macOS
定时片段只打印、不自动安装，还没在那两个系统的真机上跑过。

出品 PixelDonkeyStudio。实测，不是估算。MIT 许可证。
