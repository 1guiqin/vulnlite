# VulnLite 自动化漏洞扫描报告

> **目标数量**：1　|　**整体风险**：**高危**　|　**发现总数**：11

- 扫描会话：`B-0f7c0f0f8d`
- 开始时间：2026-12-07T19:36:34+08:00
- 结束时间：2026-12-07T19:36:35+08:00
- 风险模型：VulnLite-RiskNet v1（准确率 0.935）
- 授权声明：仅对已获得明确授权的目标执行只读安全测试。

## 1. 风险摘要

| 目标 | 风险等级 | 评分 | 高危 | 中危 | 低危 | 开放端口 |
|---|---|---:|---:|---:|---:|---:|
| http://127.0.0.1:23866/ | **高危** | 98 | 4 | 6 | 1 | 1 |

### 优先修复清单

| # | 风险 | 类型 | 标题 | 位置 | 置信度 |
|---:|---|---|---|---|---:|
| 1 | **高危** | SQL 注入 | SQL 注入（错误回显 · MySQL 语法错误） | http://127.0.0.1:23866/product | 93% |
| 2 | **高危** | XSS | 反射型 XSS（未编码回显） | http://127.0.0.1:23866/search | 88% |
| 3 | **高危** | XSS | 反射型 XSS（未编码回显） | http://127.0.0.1:23866/product | 88% |
| 4 | **高危** | 目录发现 | 敏感路径可直接访问：/backup | http://127.0.0.1:23866/backup | 96% |
| 5 | **中危** | 图像识别 | 识别到异常错误页面（HTTP 500） | http://127.0.0.1:23866/error | 98% |
| 6 | **中危** | 目录发现 | 登录入口暴露：/login.php | http://127.0.0.1:23866/login.php | 96% |
| 7 | **中危** | 目录发现 | 发现可访问路径：/api | http://127.0.0.1:23866/api | 92% |
| 8 | **中危** | 目录发现 | 发现可访问路径：/error.log | http://127.0.0.1:23866/error.log | 92% |
| 9 | **中危** | 目录发现 | 发现可访问路径：/robots.txt | http://127.0.0.1:23866/robots.txt | 92% |
| 10 | **中危** | 目录发现 | 受限路径存在：/admin（HTTP 403） | http://127.0.0.1:23866/admin | 78% |
| 11 | **低危** | 图像识别 | 识别到登录页面 / 登录框 | http://127.0.0.1:23866/login.php | 77% |

## 2. 目标详情

### 2.1 http://127.0.0.1:23866/

- 类型：URL
- 主机：`127.0.0.1`　端口：`23866`
- 解析地址：`127.0.0.1`
- 风险等级：**高危**　评分：**98/100**
- 目录引擎：dirsearch 0.5.0
- 目录有效：7 / 108 条测试路径
- 请求数：130　页面：7　截图：2

#### 风险发现

##### 1. **高危** · SQL 注入（错误回显 · MySQL 语法错误）

- **类型**：SQL 注入
- **置信度**：93%　**风险评分**：94/100
- **位置**：`http://127.0.0.1:23866/product`
- **参数**：`id`

扫描器在参数提交后观察到数据库错误特征，或布尔条件造成了可重复的响应差异。这通常意味着用户输入被拼接进了 SQL 语句。

**证据**

```text
参数: id
Payload: "1'"
命中特征: MySQL 语法错误
响应片段: <html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '<code>1'</code>' at line 1</body></html>
```

**修复建议**

使用参数化查询 / 预编译语句，避免字符串拼接 SQL；对输入执行类型与白名单校验，收敛数据库错误回显，并为数据库账号配置最小权限。

- ML 概率：低危 0.0%　中危 2.1%　高危 97.9%

##### 2. **高危** · 反射型 XSS（未编码回显）

- **类型**：XSS
- **置信度**：88%　**风险评分**：93/100
- **位置**：`http://127.0.0.1:23866/search`
- **参数**：`q`

测试 payload 被原样写入 HTML 响应，浏览器可能将其解析为脚本并执行。该问题通常由缺少输出编码或错误的模板拼接导致。

**证据**

```text
参数: q
Payload: 'hello"><svg/onload=alert("VLT913BBB61")>'
判定: 完整 payload 原样回显
响应片段: <!doctype html><html><head><title>Search</title></head> <body><h1>Search results</h1><div class="result">You searched for: hello"><svg/onload=alert("VLT913BBB61")></div> <a href="/">Home</a></body></html>
```

**修复建议**

对所有输出执行上下文相关的 HTML / 属性 / JavaScript 编码；优先使用具备自动转义的模板引擎；部署 CSP 作为纵深防御；避免把用户输入插入 innerHTML 或事件属性。

- ML 概率：低危 0.0%　中危 4.4%　高危 95.6%

##### 3. **高危** · 反射型 XSS（未编码回显）

- **类型**：XSS
- **置信度**：88%　**风险评分**：93/100
- **位置**：`http://127.0.0.1:23866/product`
- **参数**：`id`

测试 payload 被原样写入 HTML 响应，浏览器可能将其解析为脚本并执行。该问题通常由缺少输出编码或错误的模板拼接导致。

**证据**

```text
参数: id
Payload: '1"><svg/onload=alert("VLT913BBB61")>'
判定: 完整 payload 原样回显
响应片段: <html><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '<code>1"><svg/onload=alert("VLT913BBB61")></code>' at line 1</body></html>
```

**修复建议**

对所有输出执行上下文相关的 HTML / 属性 / JavaScript 编码；优先使用具备自动转义的模板引擎；部署 CSP 作为纵深防御；避免把用户输入插入 innerHTML 或事件属性。

- ML 概率：低危 0.0%　中危 4.4%　高危 95.6%

##### 4. **高危** · 敏感路径可直接访问：/backup

- **类型**：目录发现
- **置信度**：96%　**风险评分**：92/100
- **位置**：`http://127.0.0.1:23866/backup`

该路径返回 200，可能暴露配置、备份、源码或管理能力。扫描器仅发送了只读 GET 请求，请人工确认内容与访问控制。

**证据**

```text
URL: http://127.0.0.1:23866/backup
HTTP: 200
长度: 78 字节
标题: Backup Index
跳转: （无）
备注: （无）
```

**修复建议**

立即为敏感资源增加认证与来源限制；将备份和配置文件移出 Web 根目录。

- ML 概率：低危 0.0%　中危 6.9%　高危 93.1%

##### 5. **中危** · 识别到异常错误页面（HTTP 500）

- **类型**：图像识别
- **置信度**：98%　**风险评分**：62/100
- **位置**：`http://127.0.0.1:23866/error`

图像分析识别到错误页视觉特征，且服务端返回 4xx/5xx。错误页可能泄露堆栈、框架版本或内部路径，建议人工检查。

**证据**

```text
页面: http://127.0.0.1:23866/error
HTTP: 500
图像判定: 疑似错误页面 98%
依据: HTTP 500 服务端错误；页面文本包含错误/异常特征；页面布局稀疏、有效内容较少；大面积浅色留白；内容集中且占屏比例偏低；检测到红色警示文字区域
截图: D:\文档\deepseek-harness\default-workspace\VulnLite\demo_output\data\screenshots\B-0f7c0f0f8d\T-c515aa18df\error_demo.png
```

**修复建议**

统一错误页，隐藏堆栈与调试信息，并监控 5xx 错误率。

- ML 概率：低危 3.5%　中危 76.8%　高危 19.7%

##### 6. **中危** · 登录入口暴露：/login.php

- **类型**：目录发现
- **置信度**：96%　**风险评分**：50/100
- **位置**：`http://127.0.0.1:23866/login.php`

发现登录入口，需确认是否启用 MFA、失败锁定与弱口令防护。

**证据**

```text
URL: http://127.0.0.1:23866/login.php
HTTP: 200
长度: 481 字节
标题: Console Login
跳转: （无）
备注: （无）
```

**修复建议**

为登录入口启用 MFA、速率限制与异常登录监测。

- ML 概率：低危 18.7%　中危 76.6%　高危 4.7%

##### 7. **中危** · 发现可访问路径：/api

- **类型**：目录发现
- **置信度**：92%　**风险评分**：48/100
- **位置**：`http://127.0.0.1:23866/api`

该路径返回 HTTP 200（12 字节），已被目录字典命中。

**证据**

```text
URL: http://127.0.0.1:23866/api
HTTP: 200
长度: 12 字节
标题: （无）
跳转: （无）
备注: （无）
```

**修复建议**

确认该路径是否符合预期，避免暴露调试、临时或历史文件。

- ML 概率：低危 21.4%　中危 74.7%　高危 3.9%

##### 8. **中危** · 发现可访问路径：/error.log

- **类型**：目录发现
- **置信度**：92%　**风险评分**：48/100
- **位置**：`http://127.0.0.1:23866/error.log`

该路径返回 HTTP 200（42 字节），已被目录字典命中。

**证据**

```text
URL: http://127.0.0.1:23866/error.log
HTTP: 200
长度: 42 字节
标题: （无）
跳转: （无）
备注: （无）
```

**修复建议**

确认该路径是否符合预期，避免暴露调试、临时或历史文件。

- ML 概率：低危 21.4%　中危 74.7%　高危 3.9%

##### 9. **中危** · 发现可访问路径：/robots.txt

- **类型**：目录发现
- **置信度**：92%　**风险评分**：48/100
- **位置**：`http://127.0.0.1:23866/robots.txt`

该路径返回 HTTP 200（31 字节），已被目录字典命中。

**证据**

```text
URL: http://127.0.0.1:23866/robots.txt
HTTP: 200
长度: 31 字节
标题: （无）
跳转: （无）
备注: （无）
```

**修复建议**

确认该路径是否符合预期，避免暴露调试、临时或历史文件。

- ML 概率：低危 21.4%　中危 74.7%　高危 3.9%

##### 10. **中危** · 受限路径存在：/admin（HTTP 403）

- **类型**：目录发现
- **置信度**：78%　**风险评分**：43/100
- **位置**：`http://127.0.0.1:23866/admin`

路径返回 401/403，说明资源存在但访问受限。可结合业务确认是否需要公网暴露。

**证据**

```text
URL: http://127.0.0.1:23866/admin
HTTP: 403
长度: 76 字节
标题: Forbidden
跳转: （无）
备注: （无）
```

**修复建议**

继续保持访问控制，并将管理面收敛到 VPN / 零信任网关。

- ML 概率：低危 32.7%　中危 65.4%　高危 1.9%

##### 11. **低危** · 识别到登录页面 / 登录框

- **类型**：图像识别
- **置信度**：77%　**风险评分**：32/100
- **位置**：`http://127.0.0.1:23866/login.php`

图像分析与页面结构联合识别到登录入口。登录页面本身不是漏洞，但应确认 MFA、失败锁定、弱口令防护与访问控制是否到位。

**证据**

```text
页面: http://127.0.0.1:23866/login.php
HTTP: 200
图像判定: 疑似登录页面 77%
依据: 页面包含密码输入框；页面包含 2 个表单输入项；标题/路径包含登录语义
截图: D:\文档\deepseek-harness\default-workspace\VulnLite\demo_output\data\screenshots\B-0f7c0f0f8d\T-c515aa18df\login_demo.png
```

**修复建议**

为登录入口启用多因素认证、失败锁定、速率限制和异常登录告警。

- ML 概率：低危 59.4%　中危 40.2%　高危 0.4%

#### 开放端口

| 端口 | 服务 | 状态 | 延迟 | Banner |
|---:|---|---|---:|---|
| 23866 | HTTP | open | 0 ms | HTTP/1.0 501 Unsupported method ('HEAD') \| Server: VulnLiteLab/1.0 Python/3.11.5 |

#### 目录 / 路径发现（全部测试路径）

| 路径 | 状态码 | 长度 | 分类 | 标题 / 备注 |
|---|---:|---:|---|---|
| `/api` | 200 | 12 | API 接口 | — |
| `/backup` | 200 | 78 | 备份文件 | Backup Index |
| `/error.log` | 200 | 42 | 日志文件 | — |
| `/login.php` | 200 | 481 | 登录入口 | Console Login |
| `/robots.txt` | 200 | 31 | 常见文件 | — |
| `/old` | 301 | 0 | 目录索引 | /（重定向） |
| `/admin` | 403 | 76 | 管理后台 | Forbidden |
| `/.DS_Store` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.dockerignore` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.env` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.git/HEAD` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.git/config` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.htaccess` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.svn/entries` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/.well-known/security.txt` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/CHANGELOG.md` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/Dockerfile` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/access.log` | 404 | 72 | 日志文件 | Not Found（未发现（HTTP 404）） |
| `/actuator` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/actuator/env` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/actuator/health` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/admin.php` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/admin/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/admin/login` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/administrator` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/api/docs` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/api/swagger.json` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/api/v1` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |
| `/api/v2` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |
| `/appsettings.json` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/assets/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/backup.zip` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/backup/` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/bak/` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/composer.json` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/config.json` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/config.php` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/console` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/crossdomain.xml` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/css/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/database.sql` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/db.sql` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/db/` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/debug` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/dev/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/docker-compose.yml` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/docs` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/download` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/download/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/dump.sql` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/env` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/eureka/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/export/` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/files/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/graphql` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |
| `/health` | 404 | 72 | 状态接口 | Not Found（未发现（HTTP 404）） |
| `/images/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/info.php` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/install/` | 404 | 72 | 安装入口 | Not Found（未发现（HTTP 404）） |
| `/jmx-console/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/js/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/log/` | 404 | 72 | 日志文件 | Not Found（未发现（HTTP 404）） |
| `/login` | 404 | 72 | 登录入口 | Not Found（未发现（HTTP 404）） |
| `/logs/` | 404 | 72 | 日志文件 | Not Found（未发现（HTTP 404）） |
| `/manager/html` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/metrics` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/myadmin/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/nacos/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/new/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/old/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/openapi.json` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/package.json` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/phpinfo.php` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/phpmyadmin` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/phpmyadmin/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/pma/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/private/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/readme.txt` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/redoc` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/register` | 404 | 72 | 功能入口 | Not Found（未发现（HTTP 404）） |
| `/security.txt` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/server-status` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/setup/` | 404 | 72 | 安装入口 | Not Found（未发现（HTTP 404）） |
| `/signin` | 404 | 72 | 登录入口 | Not Found（未发现（HTTP 404）） |
| `/sitemap.xml` | 404 | 72 | 常见文件 | Not Found（未发现（HTTP 404）） |
| `/solr/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/sql/` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/staging/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/static/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/status` | 404 | 72 | 状态接口 | Not Found（未发现（HTTP 404）） |
| `/swagger-ui.html` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/swagger.json` | 404 | 72 | API 文档 | Not Found（未发现（HTTP 404）） |
| `/test.php` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/test/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/tmp/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/trace` | 404 | 72 | 调试信息 | Not Found（未发现（HTTP 404）） |
| `/upgrade/` | 404 | 72 | 安装入口 | Not Found（未发现（HTTP 404）） |
| `/uploads/` | 404 | 72 | 目录索引 | Not Found（未发现（HTTP 404）） |
| `/user/login` | 404 | 72 | 登录入口 | Not Found（未发现（HTTP 404）） |
| `/v1` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |
| `/v2` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |
| `/version` | 404 | 72 | 状态接口 | Not Found（未发现（HTTP 404）） |
| `/web.config` | 404 | 72 | 敏感文件 | Not Found（未发现（HTTP 404）） |
| `/web.zip` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/wp-admin/` | 404 | 72 | 管理后台 | Not Found（未发现（HTTP 404）） |
| `/wp-login.php` | 404 | 72 | 登录入口 | Not Found（未发现（HTTP 404）） |
| `/www.zip` | 404 | 72 | 备份文件 | Not Found（未发现（HTTP 404）） |
| `/xmlrpc.php` | 404 | 72 | API 接口 | Not Found（未发现（HTTP 404）） |

#### 截图与图像识别

**1. Console Login**

- 页面：`http://127.0.0.1:23866/login.php`
- 识别：疑似登录页面（77%）
- 依据：页面包含密码输入框；页面包含 2 个表单输入项；标题/路径包含登录语义

![疑似登录页面](VulnLite_Demo_Report_assets/127.0.0.1_01_login_demo_annotated.png)

**2. Internal Server Error**

- 页面：`http://127.0.0.1:23866/error`
- 识别：疑似错误页面（98%）
- 依据：HTTP 500 服务端错误；页面文本包含错误/异常特征；页面布局稀疏、有效内容较少；大面积浅色留白；内容集中且占屏比例偏低；检测到红色警示文字区域

![疑似错误页面](VulnLite_Demo_Report_assets/127.0.0.1_02_error_demo_annotated.png)

#### 爬虫页面

| 页面 | HTTP | 标题 | 表单 |
|---|---:|---|---:|
| http://127.0.0.1:23866/ | 200 | VulnLite Test Lab | 1 |
| http://127.0.0.1:23866/search?q=hello | 200 | Search | 0 |
| http://127.0.0.1:23866/login.php | 200 | Console Login | 1 |
| http://127.0.0.1:23866/product?id=1 | 200 | — | 0 |
| http://127.0.0.1:23866/admin | 403 | Forbidden | 0 |
| http://127.0.0.1:23866/backup | 200 | Backup Index | 0 |
| http://127.0.0.1:23866/error | 500 | Internal Server Error | 0 |

## 3. 方法与免责声明

- 扫描流程：TCP 端口探测 → 同源爬虫 → dirsearch 目录探测 → SQLi/XSS 只读探测 → 无头浏览器截图与图像识别 → 本地 ML 风险分级。
- 目录探测仅发送 GET 请求，命中状态码包括 200 / 301 / 302 / 401 / 403。
- SQLi 检测基于数据库报错特征和布尔响应差异；XSS 基于未编码回显；两者均可能产生误报，需人工复核。
- 图像识别通过版式、留白、对比度、红色警示区域等特征，结合 HTTP 状态、密码输入框与页面文本进行联合判断。
- 风险模型：模型使用合成安全特征训练，仅用于风险排序；结论需结合人工复核与业务上下文。
- 本报告不构成渗透测试结论，也不代表目标不存在其他漏洞。

---

Generated by **VulnLite 1.0** · 本地运行 · 不上传扫描数据
