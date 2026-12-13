# 备忘录 · note.qaqfl.xyz

一个只属于自己的在线备忘录，界面仿 Apple 备忘录：左侧记事本、中间笔记列表、右侧编辑区。

## 功能

- **密码访问**：首次打开用设置码设置访问密码，之后任何设备打开都要输入密码解锁。密码只以 PBKDF2 哈希形式存储，登录失败 10 次锁定 15 分钟；改密码会让其他设备上的会话失效。
- **记事本**：在线新建、重命名、删除记事本（删除时笔记自动移到默认记事本，不丢失）。
- **笔记**：新建、编辑、置顶、搜索、移到其他记事本、最近删除（可恢复或彻底删除）、导出 `.md`。
- **Markdown（洛谷风格）**：标题、粗斜体、删除线、清单、表格（含 `^` / `<` 合并单元格与 `::cute-table{tuack}`）、引用、链接、图片、自动链接；原始 HTML 不解析。段落按洛谷规则：空行分段，行内换行用行尾两个空格或反斜线。
- **代码块**：语法高亮（未指定语言默认 C++），支持洛谷的 `line-numbers` 行号与 `lines=5-6` 指定行高亮。
- **洛谷扩展排版**：`:::align{center}` 居中、`:::align{right}` 居右、`:::epigraph[作者]` 引言、`::::info/success/warning/error[标题]{open}` 折叠框（可嵌套，标题支持公式），图片语法可插入 Bilibili 视频。
- **LaTeX**：行内 `$E=mc^2$`、`\(...\)`，独立公式 `$$...$$`、`\[...\]`（KaTeX 渲染，与洛谷一致）。
- **自动保存与同步**：输入后自动保存；其他设备上的修改每 20 秒 / 切回页面时自动同步，正在编辑时不会覆盖，会提示手动同步。
- 深色模式跟随系统，手机上自动变成单栏。

## 为什么不是纯 GitHub Pages

GitHub Pages 只能托管静态文件，没有服务器端，无法真正做密码验证，也无法保存和同步笔记（前端写的密码任何人查看源码就能绕过）。所以架构是：

| 部分 | 放在哪 |
| --- | --- |
| 代码 | GitHub 仓库（本仓库），push 到 `main` 自动部署 |
| 运行 | Cloudflare Worker（免费额度足够个人使用） |
| 笔记数据 | Cloudflare KV（绑定名 `NOTES`），存在自己账号下 |
| 域名 | `note.qaqfl.xyz`，绑定到 Worker，HTTPS 自动签发 |

笔记内容在 KV 中是明文存储（受密码和 Cloudflare 账号保护），不是端到端加密。不要把极敏感信息（如银行卡密码）放进来。

## 部署

首次部署需要：

1. 创建 KV 命名空间，把 id 填进 `wrangler.toml`：
   ```bash
   npx wrangler kv namespace create NOTES
   ```
2. 设置两个 Worker 密钥（不要写进代码或仓库）：
   ```bash
   npx wrangler secret put SESSION_SECRET   # 任意一串长随机字符
   npx wrangler secret put SETUP_CODE       # 一次性设置码，首次设密码时要用
   ```
3. 部署：
   ```bash
   npx wrangler deploy
   ```
4. 打开 https://note.qaqfl.xyz ，输入设置码并设置访问密码，之后设置码即失效。

可选的自动部署：仓库里预留了 GitHub Actions 工作流（本地 `.github/workflows/deploy.yml`），但它还没有启用——通过 GitHub App 写入 workflow 文件需要额外的 workflows 权限，而且运行前需要在仓库 Settings → Secrets 中配置 `CLOUDFLARE_API_TOKEN` 和 `CLOUDFLARE_ACCOUNT_ID`（API 令牌需要 Workers 脚本、KV、Workers 路由的编辑权限）。启用后每次 push 到 `main` 会先跑测试再自动部署；在此之前，更新代码后用 `npx wrangler deploy` 手动部署即可。

## 本地测试

```bash
node test/worker.test.mjs
```

测试用模拟 KV 覆盖：首次设置、登录/锁定、记事本与笔记的增删改、同步版本号、软删除/恢复、改密码使旧会话失效。

## 数据备份

单篇笔记可在界面上导出为 `.md`。全部数据在 KV 的 `data:v1` 键中（JSON），可用 Wrangler 导出：

```bash
npx wrangler kv key get "data:v1" --binding NOTES --remote > notes-backup.json
```
