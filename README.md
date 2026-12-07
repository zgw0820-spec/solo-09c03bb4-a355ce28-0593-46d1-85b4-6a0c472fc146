# NetFlow v9 接口流量核对（缺数 vs 低负载）

网管把交换机上报的 NetFlow v9 记录用来核对接口流量。扩容前需要区分两件事：

- **负载真的低**：序号连续、模板可用、字节如实累计；
- **采集在缺数**：UDP 丢包/乱序、模板未到或缺口封存后旧模板不可信，导致部分包**未计量**。

本项目用 Python 接收**真实 NetFlow v9 UDP 报文**，按 `(发送方 IP, NetFlow v9 Source ID)` 分路，按包序去重/重排/解码，维护每路的补包时限、暂存上限、缺口封存与四类包号清单，并通过 FastAPI 输出各接口**已确认字节数**和待补/已封存/主动丢弃/缺模板未计量的包号；同时内置可通过 HTTP API 触发的**真实 UDP 乱序、重复、丢包样例发送器**和 CLI。

针对“NetFlow 出现缺号时要不要先查采集机 UDP 接收队列”这一运维判断，本版本新增**在线观察轮次（observation round）** API：一次只允许开一轮，开始/结束各取一次 Linux 监听 UDP 套接字的内核 `sk_drops` 累计读数（`/proc/net/udp[6]` 末列，整只套接字总量），报告两次实际取样时刻、窗口内各路**新增封存次数**（观察账本独立于分路状态，观察期间照常收包与重置，重置分路不抹掉本轮封存）以及内核丢包增量；读数缺失或两次不是同一套接字时内核丢包标为 `unknown`，封存统计照常给出。另附 `POST /api/demo/kernel-overflow` 与 `scripts/observation_demo.py`，可用 Docker Compose 一键演示“本地真实 UDP 大报文突发把监听套接字内核溢出计数打高 → 在无来包时结束观察 → 重复结束返回原报告”。

## 1. 语义契约（实现与之一致）

每一路 `(sender_ip, source_id)` 独立维护序号账本：

1. **分路**：UDP 对端 IP + v9 头 `Source ID`（偏移 16 的 u32）。不同交换机/不同 Source ID 互不影响。
2. **先等模板**：每路第一个可解码的模板用于解码数据；模板从**所在包**起生效——同一包内先吸收 Template Flowset，再解码 Data Flowset。普通模板支持 `INPUT_SNMP`(type=10，入接口) 与 `IN_BYTES`(type=0，入站字节)，字段宽度任意（2/4/8 字节均可），模板中附带其他字段也能解析。
3. **去重**：同一序号的后续数据报视为重复，只计一次，重复序号记入 `duplicate_sequences`。
4. **按序解码**：只有 `next_seq` 对应的包才解码入账；超前到达的包进入有界暂存缓存，序号连续后按序释放。
5. **缺号等待与封存**：发现缺口后启动该路 `gap_timeout_seconds` 时限；到期把窗口内从未到达的序号记入 `sealed_sequences`（**封存**），随后释放整段缓存。封存是终态：
   - 封存后才到达的该序号包记入 `late_sequences`，**不补算**字节；
   - 封存后的数据只接受**出生包序号排在封存边界之后**的模板（`template.birth_seq > seal_boundary`）。仍引用缺口前模板的数据包记入 `unmetered_sequences`，原因 `template_before_sealed_gap`；
   - 完全找不到模板 ID 的包记 `no_template_for_id_<id>`；模板缺 10/0 字段、解码失败等也进同一清单并带原因。
6. **缓存上限两种策略**（每路可配 `max_buffer_packets` 与 `on_buffer_full`）：
   - `seal_early`（默认）：缓存满时立即封存当前缺口并释放积压，触发包随后入序；
   - `drop_excess`：缓存满时把新到的超额包直接丢弃，序号记入 `dropped_sequences`。
7. **不处理**设备重启（序号基线取该路首个收到的序号）与 32 位序号回绕。

> 为什么有“缺口后只认缺口之后的模板”这条保守规则：NetFlow v9 模板会周期重发且 Template ID 可能被重定义；丢包恰好可能丢掉携带新模板的包。若沿用缺口前的旧模板解码缺口后数据，可能把字段布局对不上的记录误算成字节。因此封存后要求看到缺口之后的模板才继续计量，其余包明确列入“因缺模板未计量”，让“低负载”和“缺数”在 API 里可分开核对。样例 `loss`（旧模板）与 `loss_refresh`（缺口后重发模板）对照演示这一点。

## 2. 目录结构

```
/workspace
├── app/
│   ├── netflow9.py      # NetFlow v9 编解码（真实报文解析 + 样例编码）
│   ├── lanes.py         # 分路状态机：去重/重排/超时封存/缓存策略/记账/封存事件监听
│   ├── receiver.py      # asyncio UDP 监听（显式套接字 + 可选 SO_RCVBUF）+ 缺口超时扫描
│   ├── kernel_stats.py  # /proc/net/udp[6] 单套接字 sk_drops 读数与两次取样比对
│   ├── observation.py   # 单轮在线观察状态机：起止、封存账本（抗重置）、报告/幂等重放
│   ├── udp_flood.py     # 内核溢出演示用的真实 UDP 大报文突发发送器
│   ├── simulator.py     # 9 种乱序/重复/丢包场景的真实 UDP 发送器
│   ├── api.py           # FastAPI：查询、配置、场景触发、观察轮次、溢出演示
│   ├── config.py        # 环境变量配置
│   └── main.py          # 入口 python -m app.main（HTTP+UDP 同进程）
├── scripts/
│   ├── send_samples.py       # CLI 样例发送（可指向任意采集器）
│   ├── e2e_check.py          # 启动真实服务 + HTTP/真实 UDP 的 48 项自检
│   ├── observation_check.py   # 观察轮次 39 项端到端自检（含重置存活/内核增量/重放）
│   └── observation_demo.py   # 观察+溢出演示驱动（start→loss 封存→UDP 溢出→stop→重放）
├── tests/
│   ├── test_netflow9.py    # 编解码单测（5）
│   ├── test_lanes.py       # 状态机单测（10，假时钟）
│   └── test_observation.py # 内核读数/观察状态机/HTTP 契约单测（17）
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── README.md
```

## 3. 快速启动

### 方式 A：Docker Compose（交付方式）

```bash
docker compose up -d --build
# 查看状态/日志
docker compose ps
docker compose logs -f netflow-collector
```

- HTTP/FastAPI：`http://localhost:8000`（交互式文档 `http://localhost:8000/docs`）
- NetFlow v9 UDP：`localhost:9995/udp`（compose 已发布 `9995:9995/udp`）

容器内 API 触发样例时默认向 `127.0.0.1:9995` 发包，即发给同进程的 UDP 监听，因此一条命令即可端到端演示：

```bash
curl -s -X POST http://localhost:8000/api/simulate/scenario \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"loss_refresh"}' | python3 -m json.tool
```

也可以用一次性 `sample-sender` profile 在同一 compose 网络里发样例：

```bash
docker compose --profile samples up sample-sender
# 或在采集器容器内执行 CLI（可换场景/目标）
docker compose exec netflow-collector \
  python scripts/send_samples.py --scenario mixed \
  --target-host 127.0.0.1 --target-port 9995 --api-base http://127.0.0.1:8000
```

观察轮次 + 内核溢出的一键演示（`demo` profile 会在独立容器里运行驱动脚本，通过 HTTP 指挥采集器自己发真实 UDP）：

```bash
docker compose --profile demo up observation-demo --build
# 等价的宿主机驱动方式（服务已在本机 8000/9995 运行时）：
python3 scripts/observation_demo.py --require-kernel-delta
```

该脚本依次：`POST /api/observations/start` → 触发一次真实 `loss` 场景（窗口内出现 `sealed=[3]`）→ `POST /api/demo/kernel-overflow`（采集器进程向自己的 UDP 9995 实发 2000 个 60 KiB 真实 UDP 报文制造接收队列溢出）→ `POST /api/observations/stop` 出报告 → 再提交一次 stop 验证原样重放。Compose 给监听套接字设置了较小的 `UDP_RCVBUF_BYTES=32768`（内核实际记账翻倍为 65536），使溢出增量在演示中稳定可复现；默认参数的溢出报文使用固定 NetFlow 序号（全部 seq=1 的合法 v9 帧），只压内核队列、不在分路里制造封存噪音。

真实交换机接入：把交换机的 NetFlow v9 导出目标指向运行本服务的主机 UDP `9995`（Docker 部署时即宿主机映射端口），模板包含 `INPUT_SNMP` 与 `IN_BYTES` 即可；无需任何额外配置，服务会按源 IP + Source ID 自动建路。

### 方式 B：本机直接运行（无 Docker 时）

需要 Python 3.11+：

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt
python -m app.main
# 默认监听 0.0.0.0:8000 (HTTP) 与 0.0.0.0:9995 (UDP)
```

另开一个终端即可跑观察演示（默认内核接收缓冲下用 3000×65000 突发也实测到千级丢包增量；脚本参数可调）：

```bash
python scripts/observation_demo.py --require-kernel-delta
# 只演示“溢出后无来包结束”，不触发 loss 封存场景：
python scripts/observation_demo.py --no-seal-demo
```

## 4. HTTP API

所有响应均为 JSON。核心查询：

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/api/health` | 健康检查、监听地址、路数、报文/解析错误计数 |
| GET | `/api/config` | 默认补包时限/缓存上限/策略 |
| PUT | `/api/lanes/config` | 按 `{sender_ip, source_id}` 设置每路参数（路不存在会预建） |
| GET | `/api/lanes` | 全部车道完整快照（序号账本、四类清单、模板、接口账、事件） |
| GET | `/api/lanes/{sender_ip}/{source_id}` | 单路快照 |
| DELETE | `/api/lanes/{sender_ip}/{source_id}` | 删除/重置一路 |
| POST | `/api/reset` | 清空全部路（body 可指定单路） |
| GET | `/api/interfaces` | 各车道各接口 `confirmed_bytes` 及按 if_index 汇总 |
| GET | `/api/interfaces/{if_index}` | 某接口跨车道汇总与明细 |
| GET | `/api/lists` | 待补/已封存/主动丢弃/缺模板未计量（另含重复、迟到）包号，带车道归属 |
| GET | `/api/state` | 上述全部状态的聚合 |
| GET | `/api/simulate/scenarios` | 场景目录与预期 |
| POST | `/api/simulate/scenario` | **实发真实 UDP 样例**并等待结局，返回发送清单 + 车道快照 |
| POST | `/api/observations/start` | 开始一轮在线观察（body 可带 `note`）；已有活动轮次返回 **409** |
| POST | `/api/observations/stop` | 结束当前轮并返回报告；无活动轮时对**最近结束的一轮原样重放**（响应头 `X-Observation-Replayed: true`）；从无轮次返回 404 |
| GET | `/api/observations/active` | 当前活动轮的实时视图（已记录封存数 + 起始内核读数）；无活动轮返回 `{"active": false}` |
| GET | `/api/observations/last` | 最近一轮完整报告；尚无报告返回 404 |
| GET | `/api/observations` | 活动视图 + 最近报告 id + 最近 50 轮历史 |
| POST | `/api/demo/kernel-overflow` | 服务端工作线程向指定 UDP 目标实发真实大报文突发，返回发送统计与突发前后整套接字丢包读数 |

观察接口同时提供单复数/短路径别名：`/api/observation/start|stop|end|active|last`、`/api/observe/start|stop|end|active|last`。

### 4.1 设置某一路的补包时限与暂存上限

```bash
curl -s -X PUT http://localhost:8000/api/lanes/config \
  -H 'Content-Type: application/json' \
  -d '{
    "sender_ip": "10.0.0.1",
    "source_id": 1001,
    "gap_timeout_seconds": 1.5,
    "max_buffer_packets": 32,
    "on_buffer_full": "seal_early"
  }'
```

- `gap_timeout_seconds`：发现缺号后等待补包的时限（秒，0.05–86400）。
- `max_buffer_packets`：乱序暂存包数上限（1–100000）。
- `on_buffer_full`：`seal_early`（提前封存）或 `drop_excess`（丢超额包并记序号）。

### 4.2 查询各接口已确认字节数

```bash
curl -s http://localhost:8000/api/interfaces | python3 -m json.tool
```

实测（连续跑过 loss / loss_refresh / duplicate / buffer_full_drop 四个场景后的全局汇总）：

```json
{
  "interfaces": [
    {"sender_ip": "127.0.0.1", "source_id": 334681, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1},
    {"sender_ip": "127.0.0.1", "source_id": 138093, "if_index": 10,
     "confirmed_bytes": 3000, "record_count": 3, "packet_count": 3},
    {"sender_ip": "127.0.0.1", "source_id": 434647, "if_index": 10,
     "confirmed_bytes": 4000, "record_count": 4, "packet_count": 4},
    {"sender_ip": "127.0.0.1", "source_id": 60624, "if_index": 10,
     "confirmed_bytes": 1000, "record_count": 1, "packet_count": 1}
  ],
  "total_confirmed_bytes_by_if_index": {"10": 9000}
}
```

### 4.3 四类包号清单

```bash
curl -s http://localhost:8000/api/lists | python3 -m json.tool
```

实测合并视图（每个条目带 `sender_ip/source_id/seq` 归属）：

```json
{
  "merged": {
    "pending_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 3}],
    "sealed_sequences":         [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 3},
                                 {"sender_ip": "127.0.0.1", "source_id": 138093, "seq": 3}],
    "dropped_sequences":        [{"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 7},
                                 {"sender_ip": "127.0.0.1", "source_id": 60624, "seq": 8}],
    "unmetered_sequences":      [{"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 4},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 5},
                                 {"sender_ip": "127.0.0.1", "source_id": 334681, "seq": 6}],
    "duplicate_sequences":     [{"sender_ip": "127.0.0.1", "source_id": 434647, "seq": 2}],
    "late_sequences": []
  }
}
```

单路快照里还带有 `unmetered_reasons`、`sealed_ranges`、`seal_boundary`、`templates[].birth_seq`、`counters` 与最近事件，便于核对判定依据。

### 4.4 通过 API 实发乱序 / 重复 / 丢包样例

`POST /api/simulate/scenario` 请求体：

```json
{
  "scenario": "loss",
  "target_host": "127.0.0.1",
  "target_port": 9995,
  "source_id": null,
  "if_index": 10,
  "byte_size": 1000,
  "gap_timeout_seconds": 0.7,
  "max_buffer_packets": 64,
  "on_buffer_full": "seal_early",
  "settle": true,
  "settle_timeout_seconds": 8
}
```

- `source_id` 缺省随机，保证每次演示是隔离的新车道；想复现同一车道可固定。
- 接口会先用场景配置（或请求覆盖值）预建车道，再在工作线程里用标准 UDP socket 发送**合法 NetFlow v9 报文**（含 20 字节 v9 头、Template/Data Flowset、4 字节对齐），最后轮询车道状态直到结局并返回 `settled`、`settle_elapsed_seconds`、发送步清单、预期值与最终车道快照。

场景目录（`GET /api/simulate/scenarios`）：

| scenario | 发送序列要点 | 实测结局（byte_size=1000, if=10） |
| --- | --- | --- |
| `ordered` | T1 + 数据 2–6 顺序 | 确认 5000；四个清单全空 |
| `duplicate` | T1、D2 发两次、D3–D5 | 确认 4000（D2 只计一次）；`duplicate=[2]` |
| `reorder` | 发送 1,3,4,5,6，0.8s 后补发 2（时限 3s） | 确认 5000；无封存/待补 |
| `loss` | T1、D2，**丢 3**，D4–D6 用旧模板；时限 0.7s | `sealed=[3]`；`unmetered=[4,5,6]`（`template_before_sealed_gap`）；确认 **1000** |
| `loss_refresh` | 丢 3；seq=4 缺口后重发同一模板；D5/D6 | `sealed=[3]`；无未计量；确认 **3000**（seq2/5/6）；模板 `birth_seq=4` |
| `missing_template` | 首包 D1 无模板，T2 后 D3 | `unmetered=[1]`（`no_template_for_id_256`）；确认 1000 |
| `buffer_full_drop` | 上限 3 + `drop_excess`：4/5/6 占缓存，7/8 超额 | `dropped=[7,8]`；`pending=[3]`；缓存 3；确认 1000 |
| `buffer_full_seal` | 上限 3 + `seal_early`：D7 触发提前封存 | `sealed=[3]`；`unmetered=[4,5,6,7]`；确认 1000 |
| `mixed` | D2 重复、丢 3、D4 旧模板、T5 刷新、D6/D7 | `duplicate=[2]`、`sealed=[3]`、`unmetered=[4]`；确认 **3000** |

一次 `loss` 调用的真实返回摘要（本机实测，`settle_elapsed_seconds=0.706`）：

```json
{
  "scenario": "loss",
  "lane_key": {"sender_ip": "127.0.0.1", "source_id": 334681},
  "settled": true,
  "sent": {"datagrams_sent": 5},
  "expectations": {"confirmed_bytes": 1000, "sealed_sequences": [3],
                   "unmetered_sequences": [4, 5, 6], "dropped_sequences": []},
  "lane": {
    "sealed_sequences": [3],
    "unmetered_sequences": [4, 5, 6],
    "unmetered_reasons": {"4": "template_before_sealed_gap",
                          "5": "template_before_sealed_gap",
                          "6": "template_before_sealed_gap"},
    "interfaces": [{"if_index": 10, "confirmed_bytes": 1000, "record_count": 1}]
  }
}
```

CLI 用法（可从任意主机向采集器发真实报文）：

```bash
python scripts/send_samples.py --list
python scripts/send_samples.py --scenario loss_refresh \
  --target-host 127.0.0.1 --target-port 9995 \
  --api-base http://127.0.0.1:8000
```

### 4.5 在线观察轮次：封存增量 × 监听套接字内核丢包

运维判断“缺号是不是采集机 UDP 接收队列溢出”时，需要在同一个时间窗内把**分路封存**与**内核套接字丢包**并列取证。观察轮次就是这个取证窗口，状态机只有三个状态：`空闲 → 活动（至多一轮）→ 已结束（保留最近报告）`。

**使用顺序**

```bash
# 1) 开始一轮（返回 observation_id 与第一次内核取样）
curl -s -X POST http://localhost:8000/api/observations/start \
  -H 'Content-Type: application/json' -d '{"note":"gap-triage-2026-12-07"}' | python3 -m json.tool

# 2) 观察期间系统照常收包、照常封存、照常可以重置分路；
#    也可以触发场景或让真实交换机继续上报。这里演示 API 实发溢出：
curl -s -X POST http://localhost:8000/api/demo/kernel-overflow \
  -H 'Content-Type: application/json' \
  -d '{"target_host":"127.0.0.1","target_port":9995,"datagrams":2000,"payload_size":60000}' \
  | python3 -m json.tool

# 3) 没有新包也可以直接结束；返回本轮报告
curl -s -X POST http://localhost:8000/api/observations/stop | python3 -m json.tool

# 4) 对最近结束的一轮重复提交结束：HTTP 200 + 同一报告体 + 响应头标记重放
curl -s -D - -o /tmp/replay.json -X POST http://localhost:8000/api/observations/stop | grep -i x-observation
```

**报告结构（实测精简样例，2026-12-07 本机，默认内核缓冲 + 2000×60 KiB 固定序号突发）**

```json
{
  "observation_id": "obs_5fb5bf5f54b642c2",
  "status": "completed",
  "started_at": "2026-12-07T11:32:44.791433+00:00",
  "ended_at": "2026-12-07T11:32:48.177228+00:00",
  "duration_seconds": 3.385796,
  "sampling_moments": {
    "start": {"wall_iso": "2026-12-07T11:32:44.791433+00:00", "unix": 1796643164.791433,
              "kernel_sample": {"available": true, "drops_total": 1699, "inode": 1297806616,
                                "family": "AF_INET", "local_address": "127.0.0.1:9995",
                                "proc_path": "/proc/net/udp"}},
    "end":   {"wall_iso": "2026-12-07T11:32:48.177228+00:00", "unix": 1796643168.177228,
              "kernel_sample": {"available": true, "drops_total": 3494, "inode": 1297806616,
                                "family": "AF_INET", "local_address": "127.0.0.1:9995",
                                "proc_path": "/proc/net/udp"}}
  },
  "sealing": {
    "totals": {"seal_episodes": 1, "sealed_sequences": 1, "lanes_with_seals": 1},
    "lanes": [
      {"sender_ip": "127.0.0.1", "source_id": 981642, "lane_key": "127.0.0.1:981642",
       "new_seal_episodes": 1, "new_sealed_sequences": 1,
       "seal_reasons": {"timeout": 1}, "sealed_sequence_numbers": [3],
       "first_seal_at": "2026-12-07T11:32:46.xxxx+00:00",
       "last_seal_at": "2026-12-07T11:32:46.xxxx+00:00"}
    ],
    "events": [ {"sender_ip": "127.0.0.1", "source_id": 981642, "reason": "timeout",
                 "sequences": [3], "count": 1, "boundary": 3} ]
  },
  "kernel_drops": {
    "status": "ok",
    "reason": null,
    "scope": "Linux sk_drops cumulative total for the single UDP listening socket (last column of /proc/net/udp[6]); whole-socket only, no per-lane attribution.",
    "socket": {"family": "AF_INET", "local_address": "127.0.0.1:9995", "inode": 1297806616},
    "start_drops_total": 1699,
    "end_drops_total": 3494,
    "drops_delta": 1795
  }
}
```

**语义要点（与实现一致）**

1. **两次实际取样时刻**：`started_at/ended_at` 与 `sampling_moments.start/end` 同时给出 UTC ISO 时间、Unix 秒、单调时钟值，以及每次内核读数本身的 `sampled_at_unix`。取样在事件循环线程内同步完成 `/proc` 读取，与 UDP 回调之间没有 await 间隙。
2. **各路新增封存次数**：观察服务在 `LaneManager` 上注册封存监听，所有封存路径（超时 `seal_gap` 与缓存满 `seal_early`）都会把事件写入本轮账本；报告按 `(sender_ip, source_id)` 汇总 `new_seal_episodes`（封存轮次）、`new_sealed_sequences`（封存序号总数，取事件精确 `count`）、原因分布与序号清单，并保留逐条 `events`。
3. **重置不抹账**：账本属于观察服务而非 Lane 对象。观察期间 `DELETE /api/lanes/...` 或 `POST /api/reset` 删掉分路后，本轮已记录的封存仍出现在报告里；重置后新建的路若在同轮封存，也照常计入（已由 `scripts/observation_check.py` 第 4/7 步断言）。
4. **内核计数是整只套接字总量**：读数取自监听套接字 inode 在 `/proc/net/udp`（IPv4）或 `/proc/net/udp6`（IPv6）对应行的末列 `sk_drops`（内核累计丢包，典型为接收缓冲满）。报告只给该套接字的起止累计值与窗口增量，**不做、也无法做按路归因**；`/proc/net/snmp` 的 `Udp: RcvbufErrors` 是整机计数，本功能不使用。
5. **未知情形**：任一次读数失败（无套接字、`/proc` 不可读、找不到 inode 行、行格式异常）→ `kernel_drops.status="unknown"` 并给出 `reason`（`start_reading_missing:*` / `end_reading_missing:*`）；两次读数的 inode 不同（监听套接字被重建）→ `unknown` / `different_listening_socket_between_samples`；同 inode 但计数回退 → `unknown`。这些情况下 `drops_delta=null`，但 `sealing` 封存统计与报告其余部分照常完整给出。
6. **幂等结束**：活动轮调用 stop 会定稿并保存报告；之后对**最近结束的一轮**重复 stop 直接返回同一个报告对象（JSON 体逐字一致），响应头 `X-Observation-Replayed: true`。开始新一轮后，“最近一轮”变为新报告。
7. **空窗可结束**：窗口内没有任何新包/封存时 stop 同样返回 200，`sealing.totals` 全为 0、`lanes=[]`，内核增量照常计算。
8. **溢出演示端点** `POST /api/demo/kernel-overflow`：在工作线程用普通 UDP socket 实发报文；默认 `valid_netflow=true`、`sequence_mode="fixed"`——报文是结构合法的 v9 帧（20 字节头 + 零填充 Template FlowSet），所有探测包共用 seq=1，因此接收侧只产生重复计数、不产生封存，保证演示报告里的封存统计只来自你主动触发的场景。设 `sequence_mode="incrementing"` 可让内核丢包直接在探测路里形成缺口封存，用于演示“内核溢出 → 缺号 → 封存”的完整因果链。

## 5. 环境变量

| 变量 | 默认 | 作用 |
| --- | --- | --- |
| `HTTP_HOST` / `HTTP_PORT` | `0.0.0.0` / `8000` | FastAPI 监听 |
| `UDP_HOST` / `UDP_PORT` | `0.0.0.0` / `9995` | NetFlow v9 UDP 监听 |
| `UDP_RCVBUF_BYTES` | `0`（内核默认 `net.core.rmem_default`） | UDP 监听套接字 `SO_RCVBUF` 请求值；Linux 对设置值按记账翻倍，设小（如 `32768`）可让溢出演示稳定复现 |
| `GAP_TIMEOUT_SECONDS` | `2.0` | 新建车道的默认补包时限 |
| `MAX_BUFFER_PACKETS` | `64` | 新建车道的默认暂存上限 |
| `BUFFER_FULL_POLICY` | `seal_early` | 默认缓存满策略（`seal_early`/`drop_excess`） |
| `SWEEP_INTERVAL_MS` | `50` | 超时扫描周期 |
| `LIST_CAP` | `5000` | 各类清单单路最多保留的序号条数（超出置 `*_truncated`） |

车道级参数优先于环境变量，通过 `PUT /api/lanes/config` 设置。

## 6. 自测与实测结果

本仓库自带三层自动化自测，均在本机（Linux 7.0 内核，Python 3.11.2，FastAPI 0.165.2 / uvicorn 0.55.0 / Pydantic 2.14.4）真实运行通过：

```bash
# 1) 编解码 + 状态机 + 观察轮次/内核读数单测（假时钟与脚本化取样，确定性覆盖）
python -m unittest discover -s tests -v
# 结果：Ran 32 tests ... OK（5 codec + 10 lanes + 17 observation/kernel/HTTP）

# 2) 端到端：脚本自动拉起 python -m app.main（HTTP 18080 / UDP 19995），
#    通过 HTTP 触发全部 9 个真实 UDP 场景并逐项断言，再验证查询/配置/重置/CLI
python scripts/e2e_check.py
# 结果：48/48 checks passed / ALL E2E CHECKS PASSED

# 3) 观察轮次端到端：自动拉起服务（HTTP 18081 / UDP 19996，UDP_RCVBUF_BYTES=32768），
#    覆盖 404/409 状态机、两轮取样时刻、loss 封存、reset 后账本存活、重置后继续收包、
#    真实溢出内核增量、报告字段、重复 stop 逐字重放、别名路径、日志无 Traceback
python scripts/observation_check.py
# 结果：39/39 checks passed / ALL OBSERVATION CHECKS PASSED
```

e2e 覆盖的关键流程包括：顺序累计与重复去重（字节不双计）、乱序在时限内齐套按序释放、超时封存 + 缺口前模板失效 + 迟到包不补算、缺口后模板刷新恢复计量、模板先于/晚于数据、缓存满两种策略、按 IP+Source ID 分路、`/api/interfaces`、`/api/lists`、`/api/state`、车道配置校验与删除、CLI 子进程发真实 UDP 并被服务确认。

另外手工在默认端口（8000/9995）启动服务，用 API/CLI 实发了 `loss`、`loss_refresh`、`duplicate`、`buffer_full_drop`、`mixed`，返回数字与上文表格一致；服务日志仅有预期的 `gap_sealed` WARNING 与观察/溢出 INFO，无 Traceback。

观察专项实测（2026-12-07，本机 loopback）：

- `scripts/observation_check.py`：溢出突发 2000×60000 B（固定序号合法 v9），套接字 `sk_drops` 读数 `0 -> 965`（inode 不变），报告 `kernel_drops.status=ok / drops_delta=965`；同轮 `loss` 车道 `127.0.0.1:880123` 封存 `[3]`，在 `POST /api/reset` 删掉该路（随后 GET 404）后，报告仍列出该路 `new_seal_episodes=1 / sealed_sequence_numbers=[3]`；重复 stop 返回体与首次报告相等且响应头 `X-Observation-Replayed: true`。
- `scripts/observation_demo.py` 对**默认内核缓冲**（未设 `UDP_RCVBUF_BYTES`，`SO_RCVBUF` 实际 212992）的服务跑默认参数（2000×60000 B）：突发 1.75 s 发完 120 MB，整只监听套接字累计丢包 `1699 -> 3494`，本轮增量 **1795**；封存统计仅来自 `loss` 场景车道（`sealed=[3]`，1 轮 1 号），固定序号溢出探测路无封存；重复结束原样返回报告。另一次 3000×65000 B 突发测得增量 1699；compose 同款 `UDP_RCVBUF_BYTES=32768` 环境下 observation_check 测得增量 965。
- 早期用递增序号探测的实验也验证了完整因果链：内核溢出导致探测路出现大批缺号并被 `buffer_full` 提前封存（一次报告中该路新增封存 1647 个序号），因此正式演示默认改用固定序号，把“内核队列压力”与“分路封存剧情”分离；需要演示因果链时可传 `--sequence-mode incrementing`（脚本加 `--sequence-mode incrementing`）。

### 本次交付环境的限制（如实说明）

- 构建沙箱内**没有 Docker CLI / daemon**（仅有基础镜像自带的 `docker-entrypoint.sh`），因此 `docker compose build/up` 未在本机实际执行；`docker-compose.yml` 已通过 PyYAML 解析校验（3 个服务：`netflow-collector`、`sample-sender`[profile `samples`]、`observation-demo`[profile `demo`]），Dockerfile 按 python:3.12-slim + 非 root 用户 + healthcheck 编写，且 `COPY scripts` 会带上两个新脚本。应用本体已用与容器相同的入口 `python -m app.main`、并以与 compose 相同的 `UDP_RCVBUF_BYTES=32768` 环境在本机实测通过；在有 Docker 的主机上执行 `docker compose up -d --build` 或 `docker compose --profile demo up observation-demo --build` 即可复现。
- 未做真实交换机联调（环境无设备）；编解码按 RFC 3954 实现并对字段宽度/ flowset 长度做了防御式解析，样例报文是标准 v9 结构，可用 Wireshark 按 NetFlow v9 dissector 验证。
- 内核丢包读数依赖 Linux 的 `/proc/net/udp[6]`（本项目交付目标即 Linux 采集机）；在非 Linux 或 `/proc` 不可用环境下，观察报告的内核字段按契约标为 `unknown`，封存统计不受影响（该路径由 `tests/test_observation.py` 的注入取样器单测覆盖）。

## 7. 设计边界与未完成项

- 按需求**不处理设备重启**（不识别 uptime 重置）和 **32 位序号回绕**；序号按单调递增处理，基线为每路首个收到的序号。
- 只针对“入接口 + 入站字节”的核对场景做计量；模板若不含 type 10/0，其数据包进入未计量清单并给出原因，不会猜测字段偏移。
- 单进程 asyncio（UDP 回调与 FastAPI 同事件循环），状态在内存；重启后清单与字节归零。若需持久化/多副本或长期留存，可在此状态机之外加存储与水平分片（按 `(sender_ip, source_id)` 粘滞）。
- API 无鉴权/限流，面向内网网管核对场景；暴露到不可信网络前应加反代认证与网络策略。
- 未实现 NetFlow v5/IPFIX、Options Template 解析（目前跳过）、模板撤销与模板字段的变长编码（长度 0/65535）。
- 清单序号在极端超大缺口时以 `sealed_ranges`/压缩区间表示，普通及样例规模均逐号列出。
- 观察轮次状态在内存（至多一个活动轮 + 最近 50 份报告），进程重启后轮次与报告丢失；内核 `sk_drops` 是套接字生命周期内的累计值，监听套接字重建（如进程重启）后 inode 变化，跨重建的两次取样会按契约标为 `unknown`。内核丢包无法按车道归因，报告只到整只监听套接字粒度。
- `POST /api/demo/kernel-overflow` 的突发报文是压测/演示流量（默认固定序号的合法 v9 帧），生产排障时应改用真实流量与 `GET /api/observations/active` 观察，不要在业务高峰随意调用大报文突发。
