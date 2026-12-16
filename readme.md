

```markdown
# IOC Checker

一个用于从文本中提取 IOC（IP / 域名 / URL / SHA256），并通过 VirusTotal API 批量查询信誉的蓝队小工具。

适用于应急响应、告警研判时快速梳理样本/日志中的 IOC 并做初步是否恶意判定。

## 功能

- 从任意文本文件中提取 **IP、域名、URL、SHA256**
- 支持 **defang IOC 还原**（`hxxp`、`[.]`、`(.)`、`{dot}`、`[at]` 等常见脱敏写法）
- 调用 VirusTotal API 批量查询各 IOC 的信誉统计（malicious / suspicious / undetected）
- 内置 **免费 API 限速**（VirusTotal 免费 key 限速 4 req/min），支持 `--nofree` 关闭
- 提取出的 IOC 与查询结果分别保存，方便后续复用与归档

## 环境要求

- Python 3.8+
- 依赖包见 `requirements.txt`
- 一个 VirusTotal API Key（[免费注册地址](https://www.virustotal.com/gui/join-us)）

## 安装

```bash
git clone https://github.com/helloworld4096/ioc-checker.git
cd ioc-checker
pip install -r requirements.txt
```

## 配置

复制 `.env.example` 为 `.env`，填入你的 VirusTotal API Key：

```bash
cp .env.example .env
# 编辑 .env，写入:
# VT_API_KEY=your_virustotal_api_key_here
```

## 使用

```bash
python ioc_checker.py -f sample_input.txt
```

### 参数说明

| 参数 | 说明 | 默认值 |
|---|---|---|
| `-f, --file` | 输入文件（必填），待提取 IOC 的文本 | 无 |
| `-s, --save` | 查询结果保存文件名 | `summary.txt` |
| `-i, --iocsave` | 提取出的 IOC 保存文件名 | `ioc.txt` |
| `--nofree` | 标记付费 API，关闭免费限速 | 关闭 |
| `--append` | 以追加模式写入结果文件 | 关闭（覆盖写） |

### 示例

```bash
# 基础用法
python ioc_checker.py -f sample_input.txt

# 指定输出文件 + 追加模式
python ioc_checker.py -f sample_input.txt -s result.txt -i myiocs.txt --append

# 付费 API，跳过限速等待
python ioc_checker.py -f sample_input.txt --nofree
```

## 运行示例

输入 `sample_input.txt`（包含正常 IOC 以及多种 defang 变形样本）后运行：

![运行示例](docs/run_example.png)

结果会：
- 在终端打印提取到的各类 IOC 数量
- 逐个查询 VirusTotal 并把结果打印、追加写入 `summary.txt`
- 把提取出的 IOC 按类别写入 `ioc.txt`

## 输入样本说明

`sample_input.txt` 中覆盖了多种真实场景下常见的 IOC 形式：

- 明文 IOC：`203.0.113.45`、`http://malware.example.org/payload.bin`
- defang 变形：`hxxp://pool[.]minexmr[.]com`、`evil[.]example(.)com`
- 伪装符号：`[dot]`、`(at)`、`[at]`
- 干扰项：非 64 位十六进制、不完整域名等，用于验证提取规则不会误报

## 输出说明

**`ioc.txt`**（提取出的原始 IOC，一行一个）：

```
185.118.149.78
...
pool.minexmr.com
...
```

**`summary.txt`**（VT 查询结果摘要）：

```
ioc:e99a18c4...d1a2b3c4
恶意=6  可疑=1  无害=58
ioc:pool.minexmr.com
恶意=3  可疑=0  无害=70
...
```

> 注：实际数值随 VirusTotal 数据库实时变化。

## 实现要点

- **正则边界控制**：IP / SHA256 均使用负向前后瞻，避免把更长的字符串里的子串误匹配成 IOC
- **域名解析前缀判断**：结合 URL / 上下文排除子域名、文件名等误提取
- **refang 顺序处理**：一次性对匹配行做变形还原再做提取，兼容嵌套脱敏
- **限速兜底**：免费 API 每分钟 4 次的限制在代码中内置等待逻辑，避免 429 频繁失败
- **异常处理**：覆盖 404 / 非 200 / 请求异常，不中断批量查询

## 项目结构

```
.
├── ioc_checker.py        # 主程序
├── sample_input.txt      # 测试样本（含 defang 变形）
├── requirements.txt      # 依赖
├── .env.example          # 环境变量示例
├── .gitignore
└── docs/
    └── runexample.png       # 运行截图
```

## 声明

- 本工具仅用于**授权的安全测试与应急响应**场景，请勿用于未授权目标。
- 使用 VirusTotal API 时请遵守其服务条款及频率限制。


