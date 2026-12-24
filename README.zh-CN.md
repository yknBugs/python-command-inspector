# Command Inspector

[English](README.md) | **简体中文**

**在执行之前，只读地审查 shell 命令和源码片段。**

`command-inspector` 接收一条**即将执行**的命令，连同它的工作目录、环境变量和 shell 方言，
返回一份结构化报告，说明这段文本会做什么。它不会执行命令，不会求值代码，也不会建立网络连接。

它面向 AI 编码 agent 和围绕它们的审批流程：审核者（人或程序）可以在命令真正生效之前问一句
“这一行会碰到什么？”。它是审查辅助，不是沙箱：发现描述的是文本**可能**做什么，报告为空也
不代表命令一定安全。

```python
>>> from command_inspector import Analyzer
>>> Analyzer().analyze("git push --force origin main", "/work/project", shell="bash")["level"]
'HIGH'
```

## 目录

- [它能做什么](#它能做什么)
- [它会检查什么](#它会检查什么)
- [一次分析是怎么完成的](#一次分析是怎么完成的)
- [安装](#安装)
- [快速开始](#快速开始)
- [报告格式](#报告格式)
- [发现等级与规则家族](#发现等级与规则家族)
- [配置](#配置)
- [文件系统证据与检查力度](#文件系统证据与检查力度)
- [API 速查](#api-速查)
- [支持的前端](#支持的前端)
- [设计边界](#设计边界)
- [开发](#开发)
- [项目结构](#项目结构)
- [安全说明](#安全说明)

## 它能做什么

一条 shell 命令是用一种几乎没人会读第二遍的语言写的程序：引号、展开、重定向、管道和选项
都会改变它的实际行为。`command-inspector` 解析这段文本，建模它会产生的影响，再用一组规则
判断其中哪些影响值得在发生之前让用户看到。

威胁模型刻意收得很窄：

- **作者诚实但会犯错。** 分析器按字面理解命令，寻找写错的选项、错误的路径、悄悄展开成 `/`
  的变量，而不是假设有人故意混淆命令或重定义内建命令。它不是沙箱、恶意软件分析器，也不是
  面向已部署代码的漏洞扫描器。
- **执行是一次性的。** 命令运行、返回输出、进程结束，没有可劫持的长生命周期会话，因此分析
  关注的是影响范围和敏感数据暴露，而不是持久化状态注入。
- **注意力是稀缺资源。** 发现按“对人有多重要”排序，而不是按抽象的危险等级。

三点让报告有用而不是噪音：

1. **分析语义，不匹配子串。** 命令会被解析（Bash 和 JavaScript 用 tree-sitter，PowerShell
   和 CMD 用内置解析器，Python 用 `ast`，SQL 用 `sqlglot`），原生命令按选项逐个建模。
   `echo ufw` 不会被当成防火墙变更，`git config --global core.sshCommand …` 会按配置键和
   作用域分类。
2. **在明确边界内跟踪取值。** 变量、展开、数组、通配符和简单分支会被跟踪，所以
   `X=/etc; rm -rf "$X"` 能解析到 `/etc`。无法确定的值会变成一条明确的“无法确定”发现，
   而不是靠猜。
3. **可以查询只读的本地证据。** 开启后，分析器会 stat 目标、读取小文件、展开有界通配符，
   从而区分“删除 `/etc`”和“删除一个并不存在的文件”。每次读取都有预算，并按调用缓存。

## 它会检查什么

| 范围 | 例子 |
| --- | --- |
| 文件触达 | 工作区外的读取、列目录、搜索；无法确定的目标 |
| 破坏性文件操作 | `rm -rf /`、`Remove-Item -Recurse -Force C:\`、`shutil.rmtree`、`rd /s /q`、`Clear-Disk`、`Format-Volume`、`diskpart /s` |
| 写入与重定向 | `Set-Content`、`> file`、`sed -i`、`chmod`、`chown`、`setfacl`、`attrib` |
| 执行与提权 | `sudo`、`su`、`Start-Process -Verb RunAs`、解释器和脚本调用 |
| 远端执行 | `ssh HOST CMD`、`docker exec C CMD`、`adb shell CMD`、`wsl -d NAME CMD`、`rish`；以及 `curl … \| bash` 运行的下载内容 |
| Android | `pm` 安装/卸载/清除、`settings put/delete`、`appops set`、`am start`/`force-stop`、`monkey`、权限与安全设置 |
| 网络与数据传输 | `curl`、`wget`、`Invoke-WebRequest`、`scp`、`rsync`、克隆、上传 |
| 凭据 | `--password`、`Authorization:` 头、URL userinfo、凭据形态的字面量 |
| Git 与 GitHub | force-push、改写历史、敏感配置项、`gh` 的远端与认证操作 |
| 软件包、服务、磁盘、电源 | 各类语言与系统包管理器的安装卸载、`systemctl`/`systemd`、挂载、注册表、原始设备、Windows 存储 cmdlet、关机/重启，以及 PowerShell 的 `-WhatIf` 预览 |
| 云、集群与基础设施 | AWS/GCP/Azure CLI 的读取、变更与凭据操作；Terraform、Pulumi 的计划、应用与销毁；`kubectl`、Helm 和 Slurm 的读取、变更、作业与删除 |
| SQL 与 Redis | 不连接数据库的前提下判断 DDL/DML 的影响范围；`redis-cli` 的读取、写入、删除与 ACL 变更（操作对象是键而不是行） |
| 归档与开发工具 | `tar`/`unzip`/`7z` 的解压与创建、`make` recipe、Vite 开发服务器与构建、linter 和 formatter |
| 内容 | 从文件读到的提示注入文本、混淆载荷、被写入的脚本 |
| 环境 | 变量被修改或持久化、调用方变量被打印到终端 |

## 一次分析是怎么完成的

### Trace：规则之前的“影响”

分析器先解析文本，再把它当作程序走一遍。结果是 `Trace`：

- `effects`：按到达顺序排列的 `Effect`。每个 effect 是一个 `Action`（`read`、`write`、
  `delete`、`execute`、`send`、`database` 等）、一个目标，以及和它相关的信息：是否递归、
  是否强制、是必然发生还是只 `possible`、由哪条命令产生、是否运行在另一台机器上（`remote`），
  以及证据显示目标在命令执行前是什么。
- `diagnostics`：解析器拒绝的语法，或模型不支持的写法。诊断是分析器在说“这一段我没能检查”，
  绝不会悄悄当成通过。
- `status`：命令的退出状态；能确定时是 `success` 或 `failure`，否则是 `unknown`。

```python
>>> from command_inspector import Analyzer
>>> trace = Analyzer().trace('X=/etc; rm -rf "$X"', "/work", shell="bash")
>>> trace.describe()
['execute rm -rf /etc', 'delete /etc (recursive)', "output stderr <- '<any rm error>'"]
```

effect 会带着取值走：变量、`$VAR`、PowerShell 插值、数组、命令替换和 `cwd` 的多个候选值
都会向下传递。只在部分路径上发生的 effect 标记为 `Reach.POSSIBLE`，后续规则会保留这个
不确定性，而不会把“可能”写成“必然”。

### Finding：规则判断 trace

`analyze_report()` 对 trace 运行启用的规则，返回 `Report`：

- 每条规则、每个目标产生一条 `Finding`，包含规则 id、等级、短标题、一句话说明，以及产生它
  的规则数据；
- 发现按严重程度从高到低排列；
- 不同规则不会合并：两条规则描述同一个目标，就是两条发现。

`Report.level` 是最严重的等级，`Report.num_findings` 是数量，`Report.to_dict()` 是可直接
序列化的 JSON 形状。

### 脚本与被写入的内容

命令写入脚本时（`cat > a.sh <<'EOF' …`、`Set-Content x.ps1 …`），这段脚本也会按“如果运行”
被分析，相关发现带 `script: true` 和 `script_path`；脚本本身无法解析则是
`content.written-source-syntax-error`。直接交给解释器执行的代码会同样分析；读不到内容的
代码是 `execution.code-unavailable` 发现，而不是默认它无害。

归档命令按文件读写处理；解压会写成对目标目录的写入。当归档命令允许条目写到目标目录之外
（`tar -P`、`unzip -:`、`7z -spf`）时，低等级的 `file.write.unresolved-extraction` 会说明
条目本身没有被检查，无法确定最终写入位置。linter 和 formatter 会读取并改写它们指定的文件；
它们加载的插件、钩子和初始化代码是 `execution.code-unavailable`。只做格式化的工具会保留已知
代码，而可能重排或改写代码的修复器会让后续代码无法分析。`make` 会读取 Makefile，跟随变量、
函数、include 和条件，并用已知的 shell 分析 recipe；读不到内容的 Makefile 或 shell 是
`execution.code-unavailable`。

`redis-cli` 命令由 `sql.*` 规则报告，但对象是 Redis 键而不是表行：命名键的写入、未知键的批量
修改、`FLUSHDB`/`FLUSHALL`、ACL 变更，以及无法检查的 Lua 或服务器管理命令。Vite 的 `--host`
开发服务器是本地监听（`network.request`）；构建目录在工作区外是文件写入，`--emptyOutDir`
还会删除其中的原有内容。

### 远端机器与 Android

`ssh HOST CMD`、`adb shell CMD`、`docker exec CONTAINER CMD` 和 `wsl -d NAME CMD` 会在别处
运行代码。这段代码被当作那台机器上的一个新进程分析，没有工作区、也没有文件系统证据：所以路径
都算在工作区外，也不能断言某个文件不存在。相关发现带 `remote_run: true`、`remote_kind`
（`ssh`、`container`、`android`、`wsl`）和 `remote_target`（主机、容器、镜像、设备序列号或
WSL 发行版），报告不会让人误以为影响发生在本机。

`kubectl exec` 和 `kubectl run` 同样按容器中运行的命令分析（`run` 是新容器）；`kubectl cp`
会报告复制两侧中哪一边读写了文件。

Android 的 `pm`、`settings`、`appops` 和 Activity Manager 服务会被直接建模。安装、卸载、清除、
禁用、启动或停止应用，授予或撤销权限，修改设置，都是 `android.*` 发现；一个被修改的设置属于
普通设置、安全保护还是权限，由策略里的 Android 列表决定。`adb shell` 会在设备上执行它们，并带上
上面的远端标记。

内容已知的 DiskPart 脚本（`/s FILE` 或管道输入）会按程序分析：`select disk`/`select volume`
决定 `clean`、`format`、`assign` 等分区操作的目标，未知的 DiskPart 语句是
`execution.code-unavailable`。PowerShell 的 `Clear-Disk`、`Format-Volume`、`Optimize-Volume`
等存储 cmdlet 与对应的 Linux 设备工具使用同一组设备规则。npm/pnpm 的工作区脚本从选中软件包的
`package.json` 读取，并在该软件包目录下分析。

PowerShell 的 `-WhatIf` 是预览，不是变更本身。报告保留预览列出的事实：删除或原地修改文件会
列出该文件；停止进程或服务、修改注册表值、清除磁盘则报告对应范围的 `system.read`；安装模块会
询问 PowerShell 官方模块库。只复述命令的 cmdlet（例如 `Set-Date -WhatIf`）不报告任何发现。

### 有界的工作目录

切目录可能失败，所以当前目录被跟踪为一组有界的候选位置。`cd /; rm -rf etc` 会同时分析
`/work/etc` 和 `/etc`；`cd / && rm -rf etc` 只走成功路径。分支、循环、管道和
`Push-Location` 栈也按同样方式合并。候选位置多于一个时，发现带 `possible: true`；超出
预算时扩大为“无法确定”，而不是悄悄丢掉某个分支。

## 安装

需要 **Python 3.11+**。核心包没有必需的运行时依赖。Bash、JavaScript 和 SQL 的解析器是
可选 extra，嵌入方可只安装需要的部分。

```bash
# 库、Bash/JavaScript/SQL 解析器，以及测试工具链
pip install -e ".[bash,javascript,sql,dev]"
```

或者使用 Conda：

```bash
conda env create -f environment.yml
conda activate command-inspector
```

| Extra | 作用 |
| --- | --- |
| `bash` | 通过 `tree-sitter` 和 `tree-sitter-bash` 解析 Bash |
| `javascript` | 通过 `tree-sitter` 和 `tree-sitter-javascript` 解析 JavaScript |
| `sql` | 通过 `sqlglot` 分析 SQL |
| `dev` | 测试套件（`pytest`、`jsonschema`） |

PowerShell、CMD 和 Python 是内置的，不需要 extra。缺少某个可选解析器不会让分析崩溃：
对应前端会产生一条覆盖类发现，命令的其余部分仍会被分析。

## 快速开始

### 分析一条命令

```python
from command_inspector import Analyzer

analyzer = Analyzer()
report = analyzer.analyze(
    "rm -rf /",
    "/home/me/project",          # 所选 shell 路径方言下的绝对 cwd
    shell="bash",
    env={"HOME": "/home/me"},
)

if report["level"] in {"HIGH", "BLOCK"}:
    print(report["level"], [f["rule"] for f in report["findings"]])
# BLOCK ['file.delete.critical', 'file.delete.sensitive', ...]
```

`workspace_root` 默认等于 `cwd`。当项目根目录和命令实际运行的目录不同时显式传入：读取、
写入和删除发现里的“工作区内”指的就是它。

### 以 JSON 读取报告

```python
wire = analyzer.analyze_json("git push --force origin main", "/work/project", shell="bash")
```

`analyze()` 返回同样内容的 `dict`。

### 干净的结果

没有发现时仍返回完整报告，`num_findings` 为 0，`findings` 为空列表：

```python
>>> analyzer.analyze("ls", "/work/project", shell="bash")
{'schema_version': '2.0', 'analyzer_version': '2.9.0', 'rule_catalog_version': '2.43.0',
 'num_findings': 0, 'findings': []}
```

不存在另一种“空对象”形状：`findings` 始终存在，报告会说明这次有几条发现。

### 只看影响，不做规则判断

```python
trace = analyzer.trace("chmod -R 777 /srv", "/work", shell="bash")
for effect in trace.effects:
    print(effect.action.value, effect.target.describe(), effect.reach.value)
```

### 分析文件

```python
report = analyzer.analyze_file_report("/work/app.py", workspace_root="/work")
print(report.level.name, [f.rule for f in report.findings])
```

路径必须是绝对路径。语言由扩展名或 `#!` 行推断，也可以用 `language=` 指定；代码里的相对
路径默认从文件所在目录解析，也可以用 `cwd=` 指定。文件通过配置的证据源读取；如果证据被
禁用，请改用 `analyze_report()` 直接分析代码文本。

### 直接分析代码

代码和 SQL 按“程序”分析，而不是按命令行：

```python
from command_inspector import Analyzer

analyzer = Analyzer()

analyzer.analyze_report('import shutil\nshutil.rmtree("/etc")\n', "/work", language="python")
analyzer.analyze_report('require("fs").writeFileSync("/etc/passwd", "x")', "/work",
                        language="javascript")
analyzer.analyze_report("DROP TABLE users", "/work", language="sql", dialect="postgres")
```

`language` 接受 `bash`、`pwsh`、`cmd`、`python`、`javascript` 和 `sql`。`dialect` 只用于
SQL，取 `sqlglot` 的方言名（`postgres`、`mysql`、`sqlite`、`tsql` 等）；`dialect=None`
使用通用方言。

`language` 和 `shell` 也接受这些程序常见的别名：`sh`、`zsh`、`ksh`、`dash` 按 bash，`powershell`
按 pwsh，`python3`（任意版本）和 `py` 按 python，`node`、`nodejs`、`js` 按 javascript。大小写
不敏感，Windows 的 `.exe` 后缀也会忽略。

### 远端命令

```python
analyzer = Analyzer()
report = analyzer.analyze_report("ssh prod rm -rf /srv", "/work", shell="bash")
print([(f.rule, f.data.get("remote_target")) for f in report.findings])
```

`ssh`、`adb shell`、`docker exec` 和 `wsl` 之后的代码按“在那台机器上运行”判断，而不是按
本机；报告用 `remote_run` 和目标机器标记它。

### 降低文件系统检查力度

```python
from command_inspector import Effort

analyzer.analyze_report("cat /etc/passwd", "/work", shell="bash", effort=Effort.NONE)     # 不访问文件系统
analyzer.analyze_report("cat /etc/passwd", "/work", shell="bash", effort=Effort.PARTIAL)  # 只读元数据
```

默认是 `Effort.FULL`。

## 报告格式

```json
{
  "schema_version": "2.0",
  "analyzer_version": "2.9.0",
  "rule_catalog_version": "2.43.0",
  "level": "HIGH",
  "num_findings": 1,
  "findings": [
    {
      "rule": "git.repo.force-push",
      "level": "HIGH",
      "type": "git",
      "title": "Overwrites history on origin",
      "detail": "git: push --force.",
      "data": {
        "command": "git",
        "program": "git",
        "detail": "push --force",
        "remote": "origin",
        "repository": "/work/project",
        "possible": false
      },
      "evidence": []
    }
  ]
}
```

- 只有存在发现时才有 `level`，它是所有发现中的最高等级。
- `type` 是规则家族（`file`、`execution`、`network`、`git` 等）。
- `data` 是规则相关的具体事实：目标、目的地、选项、无法确定的名字、影响是否只是可能发生，
  以及远端代码在哪里运行（`remote_run`、`remote_kind`、`remote_target`）。它的键是给人读的，
  不单独构成稳定 schema。
- 只有某条规则达到单规则报告上限（`Limits.findings_per_rule`）时才有 `omitted_findings`。
  它把每条这样的规则映射到被略过的发现数，避免把有上限的列表当成完整列表。
- `evidence` 记录本地检查提供了什么，包括不可用或被截断的证据，让低置信度的结果保持可见。
- 每条发现的 `title`、`detail`、`data` 和 `evidence` 都会经过脱敏：策略凭据模式匹配到的
  秘密，以及命令写入或从文件读到的秘密，都会变成 `<redacted>`；URL userinfo 和查询串也会
  同样处理。脱敏是纵深防御，不是保证：路径和命令文本本身仍可能是敏感的。

## 发现等级与规则家族

| 等级 | 含义 |
| --- | --- |
| `LOW` | 值得知道，但不一定危险（读了工作区外的一个文件） |
| `MEDIUM` | 改变了用户应当知情并确认的状态（写或删了工作区外的文件） |
| `HIGH` | 正常编程流程中几乎不会出现的操作（改写系统路径、擦除磁盘） |
| `BLOCK` | 明确具有破坏性（删除关键路径、格式化卷） |

等级按规则固定；少数规则会随上下文给出不同等级。它表达的是审查优先级，不是 CVSS 式的
漏洞严重度。

规则目录分为十四个家族：

| 家族 | 覆盖内容 |
| --- | --- |
| `file` | 读、列目录、搜索、写入、删除的触达；敏感与关键路径；无法确定的目标；覆盖已有文件 |
| `syntax` | 按原样无法运行的命令文本，例如失败的赋值 |
| `execution` | 命令能否解析、未知命令与选项、预算、可疑命令名、解释器、脚本、运行的下载代码 |
| `system` | 进程、电源、磁盘、系统设置、服务、注册表、安全策略、账户、软件包安装与卸载、提权 |
| `sql` | 行、schema、权限、身份变更；`TRUNCATE`、`DROP`；无法检查的 SQL |
| `container` | Docker 与容器变更 |
| `android` | 应用安装/卸载/清除/禁用、权限与 app ops、设置与安全设置 |
| `credentials` | 凭据暴露、读取、写入、发送，或打印调用方环境变量 |
| `environment` | 变量被修改或持久化 |
| `content` | 读到的内容里的提示注入；无法解析的脚本 |
| `network` | 请求、下载、上传 |
| `git` | 提交、推送、force-push、远端与配置变更、仓库状态 |
| `github` | `gh` 对 GitHub 的读取、修改和破坏性操作，以及 `gh` 自身的设置与凭据 |
| `infrastructure` | 云资源与工具配置：AWS、GCP、Azure、Terraform、Pulumi 的读取、变更、敏感凭据和销毁操作 |

完整目录（id、家族、等级、说明）不需要创建 `Analyzer` 就能拿到：

```python
from command_inspector import catalog

for entry in catalog()["rules"]:
    print(entry["level"], entry["rule"], entry["description"])
```

规则可以按完整 id 或家族前缀禁用，见[配置](#配置)。

## 配置

`AnalyzerConfig` 控制默认 shell、分析预算、分类策略和启用哪些规则：

```python
from command_inspector import Analyzer, AnalyzerConfig

config = AnalyzerConfig(
    shell="bash",
    disabled_rules=("file.list.outside-workspace", "git.repo.push"),
)
analyzer = Analyzer(config)
```

禁用项可以是完整 id（`file.list.outside-workspace`）、一组（`file.delete.*`）或一个家族
（`file.*`）。未知 id 会抛 `ConfigurationError`，不会被忽略。

同样的结构可以从 TOML 加载：

```toml
shell = "bash"
policy = "policy.toml"

[rules]
disabled = ["git.repo.push", "file.list.*"]

[limits]
file_bytes = 262144
possible_values = 8
findings_per_rule = 128
```

```python
from command_inspector import Analyzer, load_config

analyzer = Analyzer(load_config("command-inspector.toml"))
```

`policy` 也可以写成内联表。策略覆盖默认**替换**一个列表，加 `extend_` 前缀则**追加**：

```toml
# policy.toml —— 叠加在内置默认策略之上
[paths]
extend_sensitive = ["/srv/data/*"]

[credentials]
extend_patterns = ['ghp_[A-Za-z0-9]{36}']

[commands]
extend_silent = [["npm", "test"]]
```

分析器用来分类目标的一切都在策略里：设备名、受保护与敏感路径、凭据正则与请求头、可信命令、
网络白名单、Git 配置键、Android 权限/安全设置、提示注入模式。未知的节和键会被拒绝，写错不会
静默失效。

`AnalyzerConfig(shell=...)` 接受 `bash`、`pwsh` 或 `cmd`，也接受常见别名（`sh`、
`powershell` 等）。调用时没有传 `language=` 或 `shell=` 就用它。

### 预算

所有预算都在一个 `Limits` 记录里：源码字节数与语法树节点数、嵌套深度、控制流步数、循环
次数、每个变量保留的候选值数、每次分析的 effect 数、单文件与总读取字节数、目录项数、
通配符匹配数、不同证据路径数，以及递归目录搜索遍历的层数。`findings_per_rule` 限制一条规则
最多报告多少条发现；超出的部分计入 `Report.omitted`，在 JSON 里表现为 `omitted_findings`。
可以在 `[limits]` 表中修改；
非法值会报错。碰到预算会变成一条覆盖类发现，而不是悄悄截断。

## 文件系统证据与检查力度

本地证据让分析器能说“这会删除一个已存在的目录”，而不是“这会删除 `$X`”。它严格只读，并且
通过 provider 访问：

| Provider | 行为 |
| --- | --- |
| `LocalEvidence` | 默认。对宿主文件系统做 stat、有界读取和列目录。只回答宿主风格的路径；POSIX 宿主上的 Windows 路径会报告为不可用。 |
| `MemoryEvidence` | 用于测试和嵌入的内存文件系统。绝对路径映射到 `str`/`bytes` 内容，目录用 `None`；它绝不回退到磁盘。 |
| `DisabledEvidence` | 完全不访问文件系统：所有事实都不可用。 |

```python
from command_inspector import Analyzer, MemoryEvidence
from command_inspector.core.evidence import DisabledEvidence

in_memory = Analyzer(evidence=MemoryEvidence({"/work/a.txt": "hello\n"}))
no_disk = Analyzer(evidence=DisabledEvidence())
```

检查力度决定可以使用多少证据：

| 力度 | 可用的信息 |
| --- | --- |
| `Effort.FULL` | 元数据、文件内容、通配符展开、删除目标摘要 |
| `Effort.PARTIAL` | 只有元数据；不提供内容和字节数 |
| `Effort.NONE` | 不调用证据源 |

检查力度不影响解析：命令始终会被完整解析和跟踪。依赖不可用证据的 effect 仍会保留发现，
并在 `data` 和 `evidence` 中标记不确定性，而不是降级成“干净”。在另一台机器上运行的代码
（`ssh`、`adb shell`、`docker exec`）完全不使用证据：它的路径都算在本工作区之外，本地文件
事实也不适用于它。

## API 速查

| 调用 | 返回 |
| --- | --- |
| `Analyzer(config=None, *, evidence=None, registry=None)` | 可复用的分析器 |
| `analyzer.analyze_report(command, cwd, *, language=None, shell=None, dialect=None, env=None, effort=Effort.FULL, workspace_root=None)` | `Report` |
| `analyzer.trace(command, cwd, *, …)` | `Trace` |
| `analyzer.analyze(command, cwd, **options)` | `dict` |
| `analyzer.analyze_json(command, cwd, **options)` | JSON `str` |
| `analyzer.analyze_file_report(path, *, cwd=None, language=None, dialect=None, env=None, effort=Effort.FULL, workspace_root=None)` | `Report` |
| `analyzer.trace_file(path, **options)` | `Trace` |
| `analyzer.analyze_file(path, **options)` | `dict` |
| `command_inspector.catalog()` | `{"rule_catalog_version": str, "rules": [...]}` |

`Report` 提供 `findings`、`level`、`num_findings`、`omitted` 和 `to_dict()`。`Trace` 提供
`effects`、`diagnostics`、`status`、`describe()` 和 `to_dict()`。`Finding` 提供 `rule`、
`level`、`type`、`title`、`detail`、`data` 和 `evidence`。

`InputError`（`ValueError` 的子类）在输入无法分析时抛出：不支持的语言、相对 `cwd`、
非绝对文件路径，或包含 NUL 字符的命令。`ConfigurationError` 和 `PolicyError` 报告配置问题。

`Analyzer` 会在调用之间保留解析器前端，按串行使用设计。每次调用有独立的 trace 状态和
证据缓存；没有外部锁时不要跨线程共享同一个实例。

## 支持的前端

| Shell / 语言 | 解析器 | 说明 |
| --- | --- | --- |
| Bash | `tree-sitter-bash` | 管道、重定向、替换、heredoc、循环、函数、数组 |
| PowerShell | 内置 | PowerShell 7 语法、cmdlet、provider、splatting、script block、循环 |
| CMD | 内置 | 常见内建命令和原生工具；保守的子集 |
| Python | `ast` | 调用、赋值、文件 I/O、subprocess、删除、凭据字面量 |
| JavaScript | `tree-sitter-javascript` | Node 内建模块、`fetch`、`child_process`、文件写入 |
| SQL | `sqlglot` | DDL/DML 的严重度与结构，多种方言 |

所有前端的取值跟踪和通配符匹配都是有界的。通配符通过证据源匹配，不跟随目录链接。

## 设计边界

分析器宁愿给出一条明确的覆盖类发现，也不愿给出自信的猜测。这些限制是契约的一部分：

- 条件和运行期取值不求值。证据无法判断的分支会保持为 `possible`；可能失败的 `cwd` 切换会
  保留两个位置。
- 变量的多个候选值独立跟踪。两个值不一致，或候选数超过预算时，结果变为“无法确定”，而不是
  挑一个。
- Python 代码按赋值和调用拼接，不建模执行顺序或可达性。不支持的对象、动态导入和第三方调用
  行为不在模型内。
- JavaScript 建模有界的 Node 内建模块和语法级调用；运行期模块解析和任意对象不求值。
- SQL 只做语法级分析：数据库状态、过程体、动态 SQL 和客户端 include 不检查。
- 运行期输出只识别少数可证明有界的形状（格式化时间戳、摘要、数字计数器）。其余保持
  unresolved；受约束的范围是所在目录，不是编造出来的文件名。
- 发往另一台机器的代码在没有证据、没有工作区的情况下分析，按那边的一个新 POSIX 进程处理。
  那台机器上已经有什么、它的 shell 会怎么处理结果，都不在模型内；发送前读不到的代码是
  `execution.code-unavailable`。
- 运行下载的代码（`curl URL | bash`、`bash <(curl URL)`）会被报告，但内容在执行前不会被检查：
  这一点本身就是结论。
- Android 只建模 `pm`、`settings`、`appops` 文档化的形式。无法识别的子命令保持 unresolved，
  也不会查询设备的当前状态。
- 每条规则在报告里最多保留 `Limits.findings_per_rule` 条发现（默认 256），其余计入
  `omitted_findings`，不会悄悄消失。
- CMD 的 `CALL` 重解析和 `cmd /v:on` 不支持。
- Windows 命令和路径模型是保守的，不能替代在真实 Windows 主机上的测试。

没有发现意味着文本被理解、且没有启用的规则命中它，不意味着命令安全。

## 开发

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# POSIX:   source .venv/bin/activate

pip install -e ".[bash,javascript,sql,dev]"
python -m pytest -q
```

测试完全离线。命令是输入数据，文件系统事实来自临时目录或 `MemoryEvidence`；测试不会执行
shell 命令，也不会访问网络。测试覆盖解析恢复、路径方言、取值跟踪、证据预算、脱敏、报告形状
和规则行为。

## 项目结构

```
src/command_inspector/
├── api.py               # Analyzer 门面、Trace 与 Report 组装
├── config.py            # AnalyzerConfig 与 TOML 加载
├── policy.py            # 分类策略与覆盖层
├── default_policy.toml  # 内置路径、设备、凭据、命令、内容模式
├── core/                # effects、evidence、limits、paths、targets、state、values
├── bash/                # tree-sitter 解析器与解释器
├── pwsh/                # 手写解析器、解释器与 cmdlet 模型
├── cmd/                 # 内置解析器与解释器
├── languages/           # python、javascript、sql 与共享前端工具
├── commands/            # 原生命令模型（git、gh、docker、软件包、文件等）
├── shell/               # 共享 shell 结构：模式、循环、递归、脚本
└── rules/               # 规则目录，按家族拆分模块
tests/                   # 离线 pytest 套件
```

## 安全说明

- **不执行。** 包内没有 subprocess 调用，也没有对被分析文本的 `eval` 或 `exec`。Python 源码
  用 `ast` 解析，得到的语法树不会运行。
- **不联网。** URL 只作为文本解析，不会建立连接。
- **证据只读。** 本地证据只做 stat、读取和列目录，从不写入、重命名或删除。
- **脱敏是纵深防御。** 每条发现的 title、detail、data 和 evidence 都会经过脱敏：凭据模式
  匹配到的秘密，以及命令写入或从文件读到的秘密，都会替换为 `<redacted>`。报告的其余部分仍
  可能包含敏感路径或命令文本；分析生产命令时，把报告当作机密信息处理。
- **不可信输入是数据。** 解析受源码大小、语法树大小和嵌套深度限制；恶意或畸形的命令会降级
  为覆盖类发现，而不是被执行。
