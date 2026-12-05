# 交接快照（下一会话从这里接手）

> 生成时间：2026-12-05　｜　用途：本会话上下文将满，下次新开会话先读这一页。
> 详细背景在 HANDOVER.md 与 SNI_HANDOVER.md，这里只写「现在的状态」与「还没做完的事」。

## 1. 仓库状态

| 项 | 值 |
| --- | --- |
| 工作目录 | `C:\Users\juana\Documents\ChatGPT\Adguardhome` |
| 远端 main | `feb1363d`（PR #24 合并提交） |
| 最新 Release / tag | `v2026-10-29`（此后改动均未发版） |
| 远端 | `liuzq`=liuzq2002/AdguardHome-Mod（主仓库）、`mod`/SSH=herta0426/AdguardHome-Mod（fork） |
| 本机工具链 | **无 Go**、WSL 被沙箱拒；Go 侧只能靠 GitHub Actions 编译与测试 |
| 前端 | `client_v2`（SolidJS）可用本机 node/npm 跑 typecheck / lint / test |

## 2. 已合并进 main

- PR #23：SNI 的 RST 只发给客户端（删掉发往服务端的死代码）。
- PR #24：删掉 access 的 HTTP 接口、`drop_quic`、16 个死语言键、darwin TODO。

## 3. 开着等合的 PR（全部 CI 绿、MERGEABLE）

| PR | 内容 | 备注 |
| --- | --- | --- |
| #25 | 前端死代码（6 条原子提交） | 纯删 |
| #26 | NFQUEUE 看门狗改纯 poll（−100 行） | 逻辑等价 |
| #27 | 家长控制 / 安全浏览整体删除（后端 + 前端 + CHANGELOG） | 功能面变化 |
| #29 | 明文 HTTP 按 Host 头拦截（新增 `sni_filter.http_ports`，默认 [80]） | 新功能，待真机 |
| #28 | IPv6 DNS 走 NFQUEUE 回 NODATA（`sni_filter.dns_queue_num`，默认 0 关闭） | 新功能，待真机 |

## 4. 真机验证清单

```sh
# Host 层（#29）：与 SNI 同队列号
iptables -w 2 -A OUTPUT -p tcp --dport 80 -j NFQUEUE --queue-num 7 --queue-bypass
# 然后访问一个明文 HTTP 的广告域名，预期 RST，查询日志出现 FilteredSNI 记录

# IPv6 DNS（#28）：单独队列号
ip6tables -w 2 -A OUTPUT -p udp --dport 53 -j NFQUEUE --queue-num 8 --queue-bypass
# AdGuardHome.yaml: sni_filter.dns_queue_num: 8
# 预期：被拦域名的 AAAA 查询返回 NOERROR + 空答案（NODATA），不是超时
```

## 5. 关键结论（避免重复讨论）

- **「按 IP 拦截」从未实现**，也不需要：HTTPS 由 SNI 覆盖，明文 HTTP 由 Host 覆盖（#29）。`internal/dnsforward/access.go` 的 `accessManager` 是上游原生的「客户端访问控制」（谁能用这台 DNS），与广告拦截无关，**不要动**。
- **编号不能重排**：`filtering.Reason` 的 4、5（原 safe browsing / parental）与 `stats.Result` 的 3–5 已是占位符；查询日志与统计文件按数值存储。`internal/configmigrate` 的历史迁移同样不删。
- **SNI 队列是单 goroutine 回调**（go-nfqueue 的 `socketCallback` 串行调用 `fn`），所以流表分片没有收益；优化指南里的 #1 前提不成立。
- **生成代码是手改的**：`client_v2/src/api/generated.ts` 与几个 model 文件按 openapi 手工改过（本机跑不了 `npm run api:generate`，它需要 bash 后处理）。将来有环境时跑一次确认零 diff。

## 6. 还没做

1. **ECH 剥离**（SvcParamKey=5）：出站改写 DNS 应答，删掉 HTTPS 记录里的 ech 参数。仓库里尚无应答改写代码。
2. **#28 的 v4 分支**：目前只解析 IPv6；v4 需要 IPv4 头、IPv4 UDP 校验和与 AF_INET raw socket。
3. **发版**：攒够改动后 `git tag v<当天日期>` 推 tag，workflow 自动出 arm64 Release 并更新 `version.json`。
4. **模块脚本（B 类）**：仍未替换为 v4 版；`-m owner` 真机探针未做（见 HANDOVER.md §6）。

## 7. 约束（用户明确要求，继续遵守）

- 不推送 / 打 tag / 发版，除非用户明确同意（PR 分支推送已获授权）。
- 不能动 B 类（Magisk 模块包）。
- 每次改动走「切分支 → 改 → 推 → PR → 看 CI」；本机没有 Go，CI 是唯一编译器。
- 用户的消息常常只有一句话（如「全做」「继续」），不要反复确认，直接按已定方案推进并汇报。
