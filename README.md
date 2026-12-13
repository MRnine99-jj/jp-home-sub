# 日本家宽使用小抄

## 每次开机三步
1. 打开 SpeedCat，连接香港或台湾节点。确认 SpeedCat 的**系统代理是关的**（只连接，不接管系统）。
2. 打开 Clash Verge Rev，确认**系统代理是开的**。
3. 选订阅：日常用「日本家宽」，节点选择 = 总出口（想快选日本自动）；用 Gemini / ChatGPT 用「日本家宽AI」，节点选择 = AI固定，选一个活节点，整段会话别换。

## 订阅链接
- 日常版（每 3 小时自动刷新，Clash 更新间隔 180 分钟）：https://raw.githubusercontent.com/MRnine99-jj/jp-home-sub/main/jp.yaml
- AI 版（每天早上刷新，Clash 更新间隔 1440 分钟）：https://raw.githubusercontent.com/MRnine99-jj/jp-home-sub/main/jp-ai.yaml

## 出口不对时先查
代理页往下滚看「节点选择」选的是什么，它才决定实际出口；首页显示的组和节点不算数。节点选择停在日本备胎时，出口是 SoftEther 公共中继（共享人数极高，Gemini 可能显示美国），不是家宽。用 AI 时切「日本家宽AI」订阅，节点选择 = AI固定。

## 没网时按顺序查
1. SpeedCat 还连着吗？系统代理是不是被它打开了？（应该是关）
2. Clash 系统代理开着吗？关掉再打开一次。
3. 代理页测速，换一个活着的日本家宽节点；或对订阅点一次手动更新。
4. 代理页是空的：Clash 里重启内核。

## SpeedCat 挂了才用 v2rayN
v2rayN 路由选全局、系统代理选清除、Tun 关；然后把 Clash 系统代理关掉再打开。平时不用开 v2rayN。

## 记住
- 重要账号、密码、支付不要走志愿者节点。
- AI 会话中途别换节点、别更新订阅。
- 订阅池由 Muse 云端定时刷新，关机也照常更新链接；开机打开 Clash 会自动拉最新版。
