# 小熊来信 · 圣诞贺卡（Cloudflare Pages / Netlify 完整版）

## 功能说明

- **统一首页网址（无需生成额外提卡链接）**：所有买家只需发**同一个首页网址**。
- **一键自助提取（不限 IP · 不限单设备）**：买家打开首页无需任何提取口令，点击「一键提取卡密并进入制作」即可领取 1 个专属卡密，系统自动填入卡密并直接进入制作中心。不限制同一网络（IP）下的领取数量。
- **跨设备、跨网络自由编辑**：不限制 IP，也不绑定单台设备；买家凭卡密可在任意手机、电脑、浏览器或任意网络（Wi-Fi / 4G / 5G）随时登录并继续编辑已有贺卡。
- **隐式 50 次制作上限**：买家端不展示次数限制，单个卡密累计新建最多 50 张贺卡（仍可随时修改已有贺卡；防脚本每分钟最多 6 张）。
- **收件人免登录**：收件人打开 `?c=<短ID>` 分享链接即可直接拆信，无需登录。
- **商家后台（`/admin`）**：支持一键开关首页自助提取、查看每个卡密的使用记录与累计次数（`X / 50`）、强制下线、停用卡密及手动补发卡密。

## Cloudflare Pages 部署步骤（免费、零外部数据库）

1. 在 Cloudflare 控制台 → **Workers & Pages → KV** 创建一个新的 KV 命名空间（例如 `christmas-cards-kv`）。
2. 在 **Workers & Pages → Create → Pages → Connect to Git** 中选择本仓库 `yzl1830/benevolent-gumdrop-418468`：
   - **Production branch**：`main`
   - **Build command**：`npm run build`
   - **Build output directory**：`dist`
3. 首次部署完成后，进入该 Pages 项目的 **Settings → Bindings → Add → KV namespace**：
   - **Variable name**：`CARD_KV`
   - **KV namespace**：选择第 1 步创建的 `christmas-cards-kv`
   - 保存后在 **Deployments** 里点一次 **Retry deployment** 生效。
4. 访问 `https://你的域名/admin` 初始化管理员密码（或在 **Settings → Variables and Secrets** 添加 `ADMIN_PASSWORD`）。
