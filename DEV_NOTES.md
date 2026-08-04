# CodeBook 开发笔记

> 纯前端本地密码管理器(Bitwarden 风格)。无构建步骤,三个文件:`index.html` / `style.css` / `app.js`。数据存 `localStorage`。
> 仓库:https://github.com/Ding5365/codebook.git

---

## 2026-08-04 · 安全硬化(v1 明文 → v2 加密)

### 背景 / 动机
原版功能完整但有两个实质安全问题:
1. **数据未加密**:`saveData()` 直接 `JSON.stringify(items)` 明文写 `localStorage`;主密码仅用非密码学的 djb2 hash(`hashPassword()`)在 UI 层挡门。密码/卡号/CVV 全部明文落盘。
2. **XSS**:`createDetailField()` 把字段值拼进内联 `onclick="copyToClipboard('${value...}')"`,只转义单引号;值含双引号会截断属性 → XSS。

### 本次改动(仅改 `app.js`,UI/HTML/CSS 不动)

**加密方案(WebCrypto)**
- KDF:PBKDF2-SHA256,`iterations=600000`,`salt` 16 字节(**每个 vault 只生成一次**,创建/迁移时定下,之后复用)。
- 对称加密:AES-256-GCM,整体加密 `JSON.stringify(items)` 一个 blob;**每次保存用新的 12 字节随机 IV**。密钥经 `deriveKey` 派生,`extractable:false`(原始密钥永不出 WebCrypto)。
- **密码校验不存 verifier**:解锁时派生密钥直接尝试 AES-GCM 解密,认证标签失败 = 密码错误(概率 1−2⁻¹²⁸)。新建空 vault 即加密后的 `"[]"`,所以总有密文可验。代价:无法区分「密码错」与「数据损坏」,统一报「主密码错误」。

**localStorage v2 格式**
```json
{ "version": 2, "salt": "<b64>", "iterations": 600000, "iv": "<b64>", "data": "<b64密文>" }
```
覆盖旧 key `codebook_vault`。`iterations` 存在记录里,将来可调高而无需 version 升级。

**关键架构决策:同步读 / 异步解密分离**
- 读 localStorage 是同步的、不需要 crypto → `loadData()` 改名 `getVaultEntry()`,**保持同步**,只 `JSON.parse` 返回原始对象。
- 因此 `init()` / `initLogin()` **完全不用改 async**。
- 真正 async 的只有:`handleLogin` + 4 个改数据的 handler(`handleSaveItem` / `deleteItem` / `toggleFavorite` / `handleFileImport` 的 `reader.onload`)。
- 教训:**不要**为了 WebCrypto 把整个数据层 async 化。把「读原始记录」与「解密内容」拆开,爆炸半径最小。

**三态登录分支(`getVaultEntry()` 返回值)**
| 返回 | 含义 | 动作 |
|---|---|---|
| `null` | 无 vault | 创建:校验确认≥6位 → 派生密钥 → 加密 `[]` → save → showApp |
| `{version:2,...}` | v2 加密 | 派生密钥 → `decryptVault`,失败报「主密码错误」 |
| `{items, masterHash}`(无 version) | v1 明文 | `hashPassword(pwd)===masterHash` 校验 → 派生新密钥 → save 覆盖为 v2(自动迁移) |

**XSS 修复**
- `createDetailField(label, value, type, field)`:copy 按钮改成 `<button class="copy-btn" data-field="${field}">`,值**彻底不进 HTML**。
- `dom.detailBody` 上加一个委托 click:点 `.copy-btn` 时从内存 `item` 对象按 `data-field` 取真实值再复制。

**额外硬化**
- 复制后 30s 自动清空剪贴板(`scheduleClipboardClear`),新复制重置计时;toast 改为「已复制(30 秒后自动清除)」。
- 锁定时清空 `vaultKey`/`vaultSalt`/`state.items`(内存不留明文)。
- 登录 await 期间 `loginBtn.disabled` 防重复提交。
- `init()` 顶部检测 `crypto.subtle`(非 secure context 时提示)。
- 未知格式 vault 不静默当新建(避免覆盖)。

### 新增 helper(app.js 工具区)
`bytesToBase64` / `base64ToBytes`(走二进制字符串中间量,0x8000 分块,兼容任意字节)、`deriveKey` / `encryptVault` / `decryptVault`。

### 坑 / 注意
- `btoa(str)` 对 `>0xFF` 字符会抛错 → base64 必须走「字节→单字节二进制串→btoa」路径,不能直接 `btoa(String.fromCharCode(...bytes))`(大数组还会栈溢出)。
- AES-GCM IV 必须 **每次加密都新随机**,绝不能复用(复用 IV + 同密钥 = 灾难性泄密)。本项目每次 `saveData` 都 `crypto.getRandomValues` 新 IV。
- `crypto.subtle` 仅 secure context 可用:`https` / `localhost` / `file://` 都算。本地双击打开 html(file://)正常。
- 旧 `hashPassword()` **保留**,v1 迁移校验还要用,别删。
- `state.masterPassword` 已移除;解密后只持有不可导出的 `CryptoKey`,不再在 state 里存明文密码。

### 未做(超出「硬化」范围,留待后续)
- TOTP 6 位验证码实时生成(目前只存 `otpauth://` 串)。
- 撞库检查(Have I Been Pwned)。
- 密码历史记录。
- 空闲自动锁定。
- CSV 解析仍较简陋(嵌入式换行/逗号在引号内的边界情况)。

### 验证清单(浏览器打开 index.html 手测)
1. 新建 vault → localStorage 里 `codebook_vault` 应为 `{version:2,...}` 且 `data` 是密文。
2. 正确密码解锁 / 错误密码报「主密码错误」。
3. 增删改 login/card/note + 收藏 + 编辑,刷新后数据在。
4. XSS 回归:用户名/密码填含 `"` `<>` `);` 的串,看详情点复制不弹 alert。
5. 复制后 toast 显示「30 秒后自动清除」,30s 后粘贴为空。
6. 导出 JSON/CSV(明文,有警告)+ 再导入。
7. v1 迁移:DevTools 手动塞 v1 明文(见 plan),输旧密码应进且数据在、localStorage 变 v2。
8. 锁定后 `vaultKey` 为 null。
