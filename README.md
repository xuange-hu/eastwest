# eastwest


[![ci](https://github.com/xuange-hu/eastwest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/xuange-hu/eastwest/actions/workflows/ci.yml) [![v1](https://img.shields.io/badge/tag-v1-blue)](https://github.com/xuange-hu/eastwest/releases/tag/v1)

**一条 `allow 0.0.0.0/0 -> 0.0.0.0/0` 就足以让自动化入侵在分钟级横穿内网。eastwest 把分段策略里过宽的东西向放行逐行钉出来。** 零依赖 Python 3.10+；text/json 双出口共用同一份 Report；每条结论带可复核证据。

## 三步跑通

```bash
cd eastwest
python -m pip install "eastwest @ git+https://github.com/xuange-hu/eastwest@v1"
python -m eastwest --policy config/policy.txt
python -m eastwest --policy config/policy.txt --format json
python -m eastwest --policy config/policy.txt --fail-on critical
```

第一条命令输出：

```text
eastwest report
  scanned   : 3
  findings  : 6
  [critical] EW001 policy.txt:3 any-to-any allow
             evidence: allow 0.0.0.0/0 -> 0.0.0.0/0 :any
  [high    ] EW004 policy.txt:1 no default deny
             evidence: no default deny rule found
  [high    ] EW002 policy.txt:3 management port exposed
             evidence: ports=any src=0.0.0.0/0 dst=0.0.0.0/0
  [medium  ] EW003 policy.txt:2 wide CIDR crossing zones
             evidence: src=10.0.0.0/8 dst=10.2.0.0/16
  [medium  ] EW003 policy.txt:3 wide CIDR crossing zones
             evidence: src=0.0.0.0/0 dst=0.0.0.0/0
  [medium  ] EW003 policy.txt:4 wide CIDR crossing zones
             evidence: src=172.16.0.0/12 dst=10.0.0.0/8
```

## 规则表

| ID | 严重度 | 判据 |
|---|---|---|
| EW001 | critical | source and destination are both 0.0.0.0/0 |
| EW002 | high | an any-to-any rule opens a management port |
| EW003 | medium | source or destination prefix is shorter than 16 bits |
| EW004 | high | policy never declares a default deny rule |

## 设计要点

- CIDR prefix is parsed as an integer with a bounded fallback; malformed prefixes never crash the CLI.
- A default deny is required explicitly — absence is a finding rather than an assumed secure default.
- Management ports are evaluated only on wide rules, so a scoped admin subnet is not falsely flagged.

## 输出契约

- 零命中必须写 note，明确「未命中 ≠ 安全」。
- 解析失败写 errors，不静默跳过。
- text/json 只消费同一个 Report，格式化阶段禁止二次筛选。
- `--fail-on` 控制 findings 退出码；`none` 对 findings 恒为 0；解析或 I/O 错误固定退出 2。

## 热点交叉

2026 热点：CSA 把「工作负载级分段、身份感知的东西向策略（NIST SC-7）」列为对抗 CyberStrikeAI 分钟级横移的关键缓解。firelint 管防火墙格式,eastwest 管跨区放行的语义。

## 许可

MIT — xuange-hu
