# dsh-hexparse

DeepSeek Harness 插件：给 agent 和你自己一套**十六进制 / 逆向分析 / IPv6** 工具。
纯计算 + 只读文件访问，不写文件、不联网、无外部进程。

English summary at the bottom.

## 功能

### Agent 工具（4 个，装完即在会话中可用）

| 工具 | 作用 |
|---|---|
| `hex_convert` | 文本 ↔ 十六进制；源码片段自动提取字节（`0xNN` 数组、`\xNN` 转义、IDA `NNh`、纯 hex、十进制列表），输出 6 种格式 + hexdump。编码支持 UTF-8 / GBK / Big5 / Shift-JIS / EUC-KR / UTF-16 / Latin-1 |
| `pattern_scan` | 在二进制文件里搜 IDA 风格通配 pattern（`38 84 0C ?? ?? 75 0E`），报偏移与上下文 |
| `hexdump` | 文件任意区域的标准 `offset \| hex \| ASCII` 视图 |
| `ipv6_parse` | IPv6 全量解析：展开/压缩（RFC 5952）、16 字节、分组、类型分类（GUA/链路本地/ULA/组播+范围/环回/IPv4映射/6to4/Teredo/NAT64/文档前缀）、zone id、CIDR 网络地址/掩码/范围/反掩码/地址数 |

### 侧栏页面「Hex 解析」

与 agent 工具**共用同一套实现**（宿主路由 `/api/hexparse/execute`），六个标签页：
IPv6 解析 / 文本→hex / hex→文本 / 源码→字节 / pattern 搜索 / hexdump。
跟随明暗主题与界面语言。

## 安装

任选其一（需要 DeepSeek Harness ≥ 0.3.0-rc.2）：

1. **GitHub 源**：插件页 → 添加插件 → `github:life114/dsh-hexparse`
2. **压缩包（网络不好时）**：下载本仓库 `releases/dsh-hexparse-v0.2.1.zip` → 解压 → 添加插件 → 选择解压出的 `dsh-hexparse` 文件夹
3. 开发调试：克隆本仓库后按 2 安装本地目录

安装时 DSH 会自动 `pnpm install` 拉取唯一依赖 `iconv-lite`（纯 JS，npm registry 可达即可，国内镜像亦可）。

## 典型用法（逆向分析）

1. 从目标软件源码里拿到 `byte[] { 0x38, 0x84, 0x0C, ... }`
2. `hex_convert(direction=source2bytes)` → 得到 pattern 串
3. `pattern_scan(path=目标.exe, pattern="38 84 0C ?? ?? ...")` → 定位偏移
4. `hexdump(path=..., offset=命中处)` → 查看上下文

## 限制

- 单次扫描文件 ≤ 256 MB；`pattern_scan` 最多返回 1000 处；`hexdump` 单次 ≤ 4 KB
- `hex2text` 不接受 `??` 通配符

## 更新记录

### v0.2.1
- **修复侧栏页面标签与表单文字显示原始 key**（如 `tab.ipv6`、`f.address`）：locale 服务不解析点号嵌套键，字典已全部扁平化
- **修复当前标签页与「执行」按钮白底白字不可见**：本主题的品牌高亮色 `--dsw-alias-brand-primary` 是白色，高亮元素改为反色方案（前景色底 + 背景色字），明暗主题均正常
- 编码/样式下拉改为语言中性示例（`38 84 0C`、`0x38, 0x84`、`38h 84h` 等），不再随界面语言缺词

### v0.2.0
- 新增侧栏页面「Hex 解析」（Client UI），与 agent 工具共用同一实现
- **修复安装失败**：`cordis.patch.yml` 与 `.gitignore` 带 UTF-8 BOM，DSH 的 YAML 解析器拒收（`YAMLParseError: Unexpected scalar at node end`），导致从本仓库安装必失败

### v0.1.0
- 首个版本：`hex_convert` / `pattern_scan` / `hexdump` / `ipv6_parse` 四个 agent 工具

## 许可

MIT（本插件代码）。上游数据格式规范：RFC 4291 / RFC 5952（IPv6）。

---

## English

Agent tools + sidebar page for hex / reverse analysis / IPv6 in DeepSeek Harness.
v0.2.1 fixes: sidebar locale keys flattened (dotted paths are not resolved by the
locale service), highlight colors made theme-safe (this theme's brand color is
white, which rendered white-on-white buttons). v0.2.0 fixed a UTF-8 BOM in
`cordis.patch.yml` that made installation from this repository fail with a YAML
parse error. Install via `github:life114/dsh-hexparse`, or download
`releases/dsh-hexparse-v0.2.1.zip`, unzip, and add the folder as a local plugin.
