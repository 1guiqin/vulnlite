<div align="center">
  <img src="resources/icon.png" width="88" alt="VulnLite logo" />
  <h1>VulnLite · 轻量级自动化漏洞扫描器</h1>
  <p>PyQt5 桌面应用 · 端口探测 · 同源爬虫 · dirsearch 目录发现 · SQLi / XSS · 图像识别 · 本地 ML 风险分级</p>
</div>

> **授权声明**  
> VulnLite 仅用于你拥有或已获得明确书面授权的资产。请遵守当地法律法规与测试窗口要求。
> 本项目不包含漏洞利用、凭据爆破、数据写入或持久化代码。

---

## 1. 产品概览

VulnLite 把一次轻量级外部风险评估需要的动作串成一条本地自动化流水线：

```
目标校验 → TCP 端口探测 → 同源网页爬虫 → dirsearch 目录探测
        → SQL 注入启发式检测 → 反射型 XSS 检测
        → 无头浏览器截图 → 图像辅助识别
        → 本地 ML 风险分级 → TXT / Markdown 报告
```

![总览](docs/screenshots/overview.png)

| 页面 | 说明 |
|---|---|
| ![目标管理](docs/screenshots/targets.png) | 目标管理：格式校验、去重、本地保存、批量导入 |
| ![扫描中心](docs/screenshots/scan.png) | 扫描编排：按阶段开关能力，实时进度与日志 |
| ![结果分析](docs/screenshots/results.png) | 结果分析：风险排序、证据、ML 概率、截图与修复建议 |
| ![报告中心](docs/screenshots/reports.png) | 报告中心：Markdown / TXT 导出、截图资产打包、历史载入 |
| ![资产视图](docs/screenshots/assets.png) | 资产视图：开放端口、目录命中、爬虫页面与截图画廊 |

> 上述截图来自本地测试靶场，报告中出现的 `127.0.0.1` 数据仅用于演示。
> 截图中的登录页/错误页由本地演示渲染器生成，用于展示真实的图像识别流程。

---

## 2. 功能清单

### 2.1 目标管理

- 支持 **IPv4、IPv6、域名、host:port、http/https URL**。
- 自动完成 IDNA 域名规范化、默认端口补全、路径/查询串保留。
- 格式校验：拒绝空目标、非法协议、超范围端口、URL 内嵌凭据、不完整百分号编码等。
- 去重：按 `主机 + 端口 + 路径 + 查询串` 生成 canonical key，重复目标自动跳过。
- 本地保存到 `targets.json`，支持单条添加、多行粘贴、TXT 导入/导出。
- 不展开子域、不展开 IP 段、不扫描相邻地址。

### 2.2 端口探测

- TCP Connect 并发扫描，内置 **常用端口 / Web 常用 / Top 100 / 自定义端口段**。
- 支持 `80,443,8000-8010` 形式的自定义端口。
- 已知服务映射 + 被动 Banner + HTTP `HEAD` 指纹识别，输出端口、服务、延迟、Banner。
- 对 Redis、MongoDB、MySQL、RDP、SMB、Docker API、Elasticsearch 等高风险暴露端口自动生成发现项。

### 2.3 网页爬虫与目录爆破

- 同源同端口 BFS 爬虫，限制深度、页面数、请求预算。
- 提取页面标题、HTTP 状态、表单、密码框、带参 URL、服务器头。
- 自动跳过静态资源、登出/删除类链接和外部域名。
- 手动校验重定向范围，外部重定向不会被跟随。
- **使用 dirsearch 0.5.0 官方 `DirsearchFuzzer` API 完成目录探测**，不在业务代码里重复实现 dirsearch 的请求循环。
- 使用 **108 条常见路径字典**，包含 `/admin`、`/backup`、`/login.php`；由 dirsearch 负责路径请求。
- 仅发送 GET 请求；依据 `200 / 201 / 204 / 301 / 302 / 307 / 308 / 401 / 403` 判断有效命中。
- **全部 108 条字典路径都会保留并罗列**，包括 404 未发现项和 soft-404 项；资产视图的“全部路径”标签页和报告不再只显示有效命中。
- VulnLite 在 dirsearch 结果之上做随机路径 **soft-404 / 通配响应**过滤、有效命中统计、风险分级和报告归一化。
- 如果 Python 环境没有 dirsearch，会明确提示并临时回退到内置扫描器；安装依赖后自动启用 dirsearch。
- 敏感命中（`.env`、`.git`、备份、配置、管理后台等）进入风险清单。

### 2.4 SQL 注入检测

- 从爬虫页面、带参 URL 和 GET 表单中构造测试输入，逐参数去重。
- 错误回显检测：覆盖 MySQL、MSSQL、PostgreSQL、Oracle、SQLite、JDBC、SQLSTATE 等特征。
- 布尔差异检测：对比 `AND 1=1` / `AND 1=2` 的响应相似度、长度差与状态码。
- 先采集基线，只有响应中出现**基线不存在**的数据库错误特征才判定为错误型注入。
- 不使用 `SLEEP`、不写文件、不写数据库；不进行破坏性利用。
- 证据包含参数、Payload、命中特征和响应片段。
- **POST 表单默认不测试**；用户显式开启后才会提交，并明确提示可能产生副作用。

### 2.5 反射型 XSS 检测

- 生成带唯一随机标记的 `<svg>` / `<img>` 测试 Payload。
- 对每个参数检查完整 Payload 是否以未编码 HTML 形式回显。
- 区分完整原样回显、空白归一化回显、HTML 实体编码。
- 只在 HTML 响应中检测；不执行 JavaScript、不弹窗、不发起浏览器内利用。
- 输出 Payload、回显判定、上下文片段和上下文编码建议。

### 2.6 截图与图像辅助识别

- 调用本机 **Edge / Chrome headless** 截图，保存原图与标注图。
- 找不到浏览器、渲染超时或页面不可达时，会生成**明确标注的降级渲染图**，不会伪装成真实截图。
- 使用 Pillow + NumPy 提取图像特征：
  - 亮度、对比度、边缘密度、浅色/深色占比
  - 红色警示区域比例、色彩丰富度
  - 前景内容区域、居中程度、内容占比
- 登录框/登录页识别：视觉版式 + 密码输入框 + 表单项数量 + 标题语义联合判定。
- 错误页识别：HTTP 4xx/5xx + 错误文本 + 版面稀疏度 + 红色警示区联合判定。
- 标注图会绘制候选内容区域和置信度，可在结果页或资产视图中查看。

| 登录框识别 | 错误页识别 |
|---|---|
| ![登录框识别](docs/screenshots/login-detection.png) | ![错误页识别](docs/screenshots/error-detection.png) |

### 2.7 本地机器学习风险分级

- 纯 NumPy 实现 **多项逻辑回归（Softmax）**，无需 scikit-learn 或联网下载模型。
- 6 个可解释特征：基础严重度、类别风险、证据置信度、是否具备证据、可利用性、敏感性标记。
- 1800 条合成样本，约 93% 训练集准确率。
- 每个发现输出 `高 / 中 / 低` 风险等级、0–100 风险分和三类概率。
- 同一目标的整体风险取最高项并叠加少量高危数量修正。
- 模型信息会写入报告，明确说明“仅用于风险排序，需人工复核”。

### 2.8 报告与历史

- 一键导出 **Markdown / TXT**。
- Markdown 报告自动把截图复制到 `<报告名>_assets/`，使用相对路径引用。
- 报告包含：风险摘要、优先修复清单、目标信息、证据、端口表、目录表、爬虫页面、截图、运行告警、模型说明。
- 报告导出后自动记住上次目录。
- 扫描历史自动保存在本地，最多保留 30 条；可双击载入历史并重新导出。
- 支持扫描完成后**自动导出** Markdown / TXT。

### 2.9 自动化与安全边界

- 一键自动流水线，QThread 后台执行，界面不卡顿，可随时停止。
- 实时事件总线：阶段状态、进度、请求数、发现数、日志。
- 全局请求预算（每个目标）与速率限制。
- 主机 + 端口双重范围校验，重定向同样受校验。
- 扫描前必须勾选授权确认。
- 默认仅 GET / 只读 Payload，不跟随外部重定向，不展开子域或 IP 段。
- 所有数据保存在本机，不上传云端。

---

## 3. 快速开始

### 课程设计源码提交

源码提交包：

```text
dist\VulnLite_Source.zip
```

该压缩包只包含可提交的源代码与文档，**不包含** `dist/`、`_internal/`、`.pyd`、`.dll` 等 PyInstaller 运行时文件。  
其中包含：

- 全部 `.py` 源码
- `vulnlite/ui/` 界面设计代码
- `resources/` 目录字典与图标
- `tests/` 自动化测试
- `docs/screenshots/` 界面截图
- `demo_output/` 样例报告
- `README.md`
- `课程设计说明.md`
- `源码提交说明.txt`
- `requirements.txt`

### 直接运行（Windows，推荐）

1. 找到并完整解压：

```text
dist\VulnLite_Portable.zip
```

2. 解压后进入 `VulnLite` 文件夹，双击：

```text
启动 VulnLite.bat
```

或直接双击 `VulnLite.exe`。

> `VulnLite.exe` 必须和 `_internal` 文件夹放在同一目录中。  
> 不要只把 exe 拖到桌面，也不要只复制部分 DLL；需要移动程序时请移动整个 `VulnLite` 文件夹。

### 环境

- Windows 10 / 11
- Python 3.11+（dirsearch 0.5.0 要求 Python 3.11+；已在 Python 3.11.5 上测试）
- 可选：Microsoft Edge 或 Google Chrome（用于真实网页截图）
- 依赖：PyQt5、requests、beautifulsoup4、Pillow、NumPy、dirsearch

### 源码运行

```powershell
cd VulnLite
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python run.py
```

也可以双击：

```text
start_vulnlite.bat
```

> 如果 `dist\VulnLite\VulnLite.exe` 存在，启动脚本会优先启动打包后的程序。

### 打包 Windows 可执行文件

```powershell
pip install pyinstaller
.\build_exe.ps1
```

输出：

- `dist\VulnLite\VulnLite.exe`（PyInstaller onedir / windowed）
- `dist\VulnLite_Portable.zip`（推荐分发，包含 exe、`_internal`、启动脚本和使用说明）

分发时请发送 **ZIP 压缩包**，让用户完整解压；不要只发送 exe。  
`VulnLite.exe` 必须和 `_internal` 文件夹位于同一目录，否则会报 `Failed to load Python DLL`。

### 本地演示数据

仓库中的 `demo_output/` 是一次本地靶场扫描产物：

- [Markdown 样例报告](demo_output/VulnLite_Demo_Report.md)
- [TXT 样例报告](demo_output/VulnLite_Demo_Report.txt)
- `demo_output/VulnLite_Demo_Report_assets/`（标注截图）
- `demo_output/data/`（目标、扫描历史、截图）

使用演示数据启动：

```powershell
$env:VULNLITE_DATA_DIR = "$PWD\demo_output\data"
python run.py
```

---

## 4. 使用流程

1. 打开 **目标管理**，输入目标，例如 `192.168.1.10`、`example.com`、`https://example.com/login`。
2. 打开 **扫描中心**，选择目标与检测项：
   - 端口：常用 / Web / Top 100 / 自定义
   - 爬虫：深度、最大页面数
   - 目录爆破：dirsearch 0.5.0 + 108 条只读字典
   - SQLi / XSS：可分别关闭
   - 截图：最多截图张数
   - 高级：超时、并发、单目标请求预算、自动导出
3. 勾选授权确认，点击 **开始扫描**。
4. 在右侧查看实时阶段、请求数、发现数与日志；可随时停止。
5. 扫描完成后自动进入 **结果分析**：
   - 按风险/类型/目标/关键词过滤
   - 点击任意发现，查看证据、ML 概率、修复建议和标注截图
   - 点击 **资产视图 → 全部路径** 查看所有 108 条目录请求结果（含 404）
6. 到 **报告中心** 导出 Markdown / TXT，或双击历史记录载入旧结果。

> 建议先在本地靶场或测试环境验证 Payload 行为，再对生产授权目标运行。
> SQLi / XSS 为启发式检测，误报/漏报均可能存在。

---

## 5. 架构

```mermaid
flowchart LR
    UI[PyQt5 UI] -->|ScanOptions + Targets| ENGINE[ScanEngine]
    ENGINE --> PORTS[PortScanner]
    ENGINE --> CRAWL[Crawler]
    ENGINE --> DIR[dirsearch Fuzzer]
    ENGINE --> SQLI[SQLiScanner]
    ENGINE --> XSS[XSSScanner]
    ENGINE --> SHOT[ScreenshotCapture]
    SHOT --> IMG[Image Analysis]
    SQLI --> RISK[RiskNet ML]
    XSS --> RISK
    DIR --> RISK
    PORTS --> RISK
    IMG --> RISK
    RISK --> REPORT[ReportExporter]
    RISK --> HISTORY[ScanHistory]
    UI <-->|QThread events| ENGINE
```

### 目录结构

```text
VulnLite/
├─ run.py                     # 桌面入口
├─ start_vulnlite.bat
├─ build_exe.ps1
├─ requirements.txt
├─ 课程设计说明.md               # 需求/架构/界面/算法/测试说明
├─ 源码提交说明.txt              # 源码包目录与运行说明
├─ packaging/                  # 便携版启动脚本与使用说明模板
├─ hooks/hook-dirsearch.py     # PyInstaller 收集 dirsearch 的 lib.*
├─ resources/
│  ├─ dirs.txt                # 108 条目录字典
│  ├─ icon.ico / icon.png
├─ vulnlite/
│  ├─ config.py               # 路径、端口预设、浏览器发现
│  ├─ models.py               # Target / Finding / ScanResult / ScanBundle
│  ├─ target_utils.py         # 目标校验、规范化、去重、端口解析
│  ├─ storage.py              # 目标、历史、设置持久化
│  ├─ http_client.py          # 范围校验、限速、预算、手动重定向
│  ├─ port_scanner.py         # 并发 TCP 探测与服务指纹
│  ├─ crawler.py              # 同源 BFS 爬虫
│  ├─ directory.py            # 内置字典扫描（dirsearch 缺失时的回退）
│  ├─ dirsearch_scanner.py    # ★ dirsearch Fuzzer API 适配器
│  ├─ web_inputs.py           # 注入测试输入构造
│  ├─ sqli.py                 # 错误型 / 布尔型 SQLi 检测
│  ├─ xss.py                  # 反射型 XSS 检测
│  ├─ screenshot.py           # Edge/Chrome headless + 降级渲染
│  ├─ image_analysis.py       # 登录框 / 错误页图像识别与标注
│  ├─ risk_model.py           # NumPy Softmax 风险模型
│  ├─ engine.py               # 自动化流水线与事件
│  ├─ report.py               # TXT / Markdown 报告
│  └─ ui/                     # ★ PyQt5 界面设计与交互代码
│     ├─ theme.py             # 全局 QSS 主题
│     ├─ icons.py             # 自绘矢量图标
│     ├─ widgets.py           # 通用组件/仪表盘/阶段列表/日志
│     ├─ window.py            # 主窗口、侧边栏、顶部栏
│     ├─ worker.py            # QThread 扫描线程
│     ├─ asset_dialog.py      # 资产视图
│     └─ pages/               # 总览/目标/扫描/结果/报告页面
├─ tests/
│  ├─ mock_server.py          # 仅测试使用的本地靶场
│  ├─ test_core.py
│  └─ test_ui_smoke.py
├─ scripts/
│  ├─ build_demo.py           # 生成演示数据与界面截图
│  ├─ smoke_scan.py
│  └─ make_icon.py
├─ docs/screenshots/
└─ demo_output/
```

---

## 6. 数据目录

默认：

```text
%APPDATA%\VulnLite\
├─ targets.json
├─ settings.json
├─ scans/            # 扫描历史 JSON（最多 30 条）
├─ screenshots/      # 原始截图与标注截图
├─ reports/          # 自动导出报告
└─ vulnlite.log
```

可通过环境变量覆盖，便于便携使用：

```powershell
$env:VULNLITE_DATA_DIR = "D:\VulnLiteData"
python run.py
```

浏览器路径可通过环境变量覆盖：

```powershell
$env:VULNLITE_BROWSER = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
```

如果未找到浏览器，扫描仍然继续，截图会使用明确标注的降级渲染，图像特征仍会与 HTTP 状态和表单信息联合判断。

---

## 7. 风险模型说明

| 项目 | 内容 |
|---|---|
| 模型 | Softmax 多项逻辑回归 |
| 实现 | 纯 NumPy，零外部模型下载 |
| 训练样本 | 1800 条确定性合成样本 |
| 特征 | 基础严重度、类别风险、证据置信度、证据存在、可利用性、敏感性 |
| 输出 | 高/中/低等级、0–100 分、三类概率 |
| 训练准确率 | 约 93%（随训练种子固定） |
| 用途 | 风险排序与修复优先级，不替代人工验证 |

模型训练数据由透明的安全启发式规则加随机扰动生成，**没有**使用真实漏洞库或联网训练。
因此它适用于“在同类发现中排序”，不应被解释为漏洞真实可利用性的概率。

---

## 8. 测试

```powershell
$env:QT_QPA_FONTDIR = "C:\Windows\Fonts"
python -m unittest discover -s tests -v
```

测试覆盖：

- IP / 域名 / URL / IDN / host:port / IPv6 校验
- 重复目标与非法目标
- 端口段解析
- HTTP 范围校验
- 图像登录页 / 错误页识别与标注
- ML 三档风险输出
- 本地靶场端到端扫描：端口、爬虫、dirsearch 目录、SQLi、XSS、历史、报告
- 报告截图 assets 打包
- PyQt5 主窗口、页面导航、目标添加与去重
- QThread 工作线程事件信号回归测试

当前结果：**21 个测试全部通过**（Python 3.11）。

---

## 9. 安全边界与已知限制

- 仅支持单个主机目标，不扫描网段、子域或外部域名。
- 爬虫不执行页面 JavaScript；依赖服务端渲染的站点可能抓取不完整。
- SQLi 不包含时间盲注、堆叠注入、写文件、命令执行等破坏性验证。
- XSS 只验证反射，不验证浏览器执行链；实际可利用性需要人工在授权环境复核。
- 目录扫描由 dirsearch 执行，只请求 GET；遇到 WAF 通配响应可能出现漏报。
- dirsearch 以 GPL-2.0 授权发布，本项目通过官方 Python API 调用，未修改其源码。
- 真实截图依赖本机 Edge / Chrome；headless 渲染超时会自动降级为结构渲染图。
- 报告中的“风险等级”是优先级建议，不构成渗透测试结论。
- 请勿在未授权目标上使用本工具。

---

## 10. 常见问题

**Q：`_internal` 里的 `.pyd` 文件是什么？需要打开吗？**  
`.pyd` 是 Windows 上的 Python 二进制扩展模块，本质是 DLL，不是文档或入口程序，不能双击运行。  
它们由 Python / `VulnLite.exe` 自动加载，用户不需要打开、编辑或单独移动。程序入口始终是 `VulnLite.exe` 或 `启动 VulnLite.bat`。

**Q：提示 `Failed to load Python DLL ... _internal\python311.dll`？**  
说明 `VulnLite.exe` 和 `_internal` 文件夹被分开了，或 `_internal` 复制不完整。  
请完整解压 `dist\VulnLite_Portable.zip`，进入解压后的 `VulnLite` 文件夹，双击 `启动 VulnLite.bat`。不要只把 exe 拖到桌面。

**Q：双击启动后提示找不到 Python？**  
如果你使用的是源码版，安装 Python 3.11+ 并勾选 “Add Python to PATH”；如果你使用的是便携版，请完整解压 ZIP 后运行，不要单独移动 exe。

**Q：截图全部变成降级渲染？**  
检查本机是否安装 Edge/Chrome，或通过 `VULNLITE_BROWSER` 指定浏览器路径。某些企业策略会禁用 headless 浏览器。

**Q：扫描很慢？**  
目录字典 + 注入测试会产生几十到几百个请求。可在“执行参数”中降低最大页面数、关闭部分检测项，或提高请求预算/并发。

**Q：为什么 `example.com` 和 `https://example.com` 不算重复？**  
两者使用不同默认端口（80 / 443），属于不同 Web 入口；去重按主机、端口、路径和查询串进行。

**Q：Post 表单为什么默认不测试？**  
POST 可能产生登录、下单、写入等副作用。只有在明确了解目标行为并勾选允许后才会提交。

---

<div align="center">
  <sub>VulnLite 1.0 · Local-first security assessment · 仅限授权测试</sub>
</div>
