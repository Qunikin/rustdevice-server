# RustDevice Server 实现说明

本说明对应 `rustdevice-server/`。项目来源于 RustDesk Server master，`libs/hbb_common` 已补齐到对应提交。它是 RustDevice 的会合/中继服务器，保持与 RustDesk 会合、中继协议兼容。

## 改动范围

| 位置 | 改动 |
| --- | --- |
| `libs/hbb_common/src/config.rs` | 运行期应用名改为 RustDevice，使配置、日志、提示与界面品牌一致 |
| `src/main.rs` | `hbbs` 帮助文本改为 RustDevice ID/Rendezvous Server |
| `src/hbbr.rs` | `hbbr` 帮助文本改为 RustDevice Relay Server |
| `src/common.rs` | 命令作者信息改为 RustDevice contributors |
| `ui/src/adapter/view/desktop.rs` | 服务器控制台产品名 |
| `ui/tauri.conf.json`、`ui/html/index.html`、`ui/Cargo.toml` | 控制台窗口标题、HTML 标题与说明 |
| `README.md` | RustDevice Server 文档入口 |
| `Cargo.toml`、`Cargo.lock` | 新增 `rustdevice-agent-server` 二进制；21122 中枢依赖并入根依赖图；移除未使用的 axum 0.5、headers、http、tower-http |
| `src/agent_server/main.rs`、`scripts/agent-server-smoke.mjs` | 21122 设备代理与 DSH/控制中枢（原 `agent-server/` 独立 crate，现为原生源码，见下方） |
| `docs/agent-server.md` | 21122 中枢 API、运行与冒烟文档 |

可执行文件名继续保留为 `hbbs`、`hbbr` 和 `rustdesk-utils`；合并后的 21122 中枢以 `rustdevice-agent-server` 二进制构建。数据库文件、密钥文件名、端口和会合协议不变。

## 为什么服务端不需要媒体逻辑改动

RustDevice 的以下功能全部在客户端完成/协商：

- **屏幕与声音分开传输**：控制器在登录时通过 `LoginRequest.option.disable_audio` 以及“是否请求视频订阅”来决定通道；控制器的会话不会请求不需要的通道。媒体数据在客户端间端到端加密，服务器只做会合和转发，不解析媒体上下文。
- **多设备声音**：每一路声音是一个独立的 RustDesk 会话。`hbbs` 已经支持同一台控制器同时建立多个会话，`hbbr` 支持并转发多路加密流；客户端/操作系统负责混音。因此不需要增加“声音混流”协议，也不需要服务器端解码音频。
- **蓝牙切换**：这是本机播放端的音频输出路由（A2DP/系统音频）以及 Android 的运行时权限申请，属于设备本地的系统能力；服务端只看到普通的声音会话。
- **气泡 UI、当前设备、拖拽建连、连线**：纯客户端展示与交互，服务端不参与。

因此 RustDevice Server 可以继续作为标准 RustDesk Server 使用：客户端“ID/中继服务器”指向 `hbbs`，中继使用 `hbbr`。新增的 RustDevice 21122 设备代理中枢由同一仓库构建、作为独立进程运行，见下节；它不改变 hbbs/hbbr 的会合/中继与媒体路径。

## 21122 设备代理与 DSH/控制中枢

用户明确要求由 `rustdevice-server` 开放新的 21122 端口，作为设备之间的控制与 DSH 中枢。该服务原为独立的 `agent-server/` Cargo 工程，现已并入主 crate：源码在 [`src/agent_server/main.rs`](../src/agent_server/main.rs)，由根 `Cargo.toml` 的 `[[bin]] rustdevice-agent-server` 构建，共享根 `Cargo.lock`、依赖与工具链；运行时仍是与 hbbs/hbbr 分离的进程：

- 设备通过 outbound WebSocket 注册（`role=client` 为 RustDevice 客户端，`role=dsh` 为 DSH 桥接）；
- 当前设备可以把“让目标设备控制某一台设备”的信号交给中枢，中枢转发给目标设备的 RustDevice 客户端；目标设备再发起正常的 RustDesk 连接，而不是当前设备直接操控目标设备；
- 这正是“当前设备向外共享”和“远端设备控制其他设备”的方向：当前设备只做协调，目标设备成为控制方；
- 中枢同时记录哪些设备注册了 DSH 桥接，提供 `GET /api/dsh` 供后续自动检测使用；
- DSH Web 中继已接入：目标设备运行新的 [`rustdevice-dsh-bridge`](../../rustdevice-dsh-bridge/README.md) 项目连接中枢，中枢在 `http://<hub>:21122/dsh/<device-id>/?token=<hub-token>` 中转 DSH 页面、静态资源、`/api/*` 与 `/api/remote.mux` WebSocket。已用 headless Chrome 在真实 DSH 上验证；
- RustDevice 客户端已接入：消费 `control_request` 并在桌面目标端发起正常 RustDesk 连接、通过拖拽发送委派控制信号、自动检测 `/api/dsh` 并从 agent 气泡打开中转页；中枢跟踪 `control_result` 的 `started`/`ended`/`failed`/`unsupported`，向协调方推送 `delegated_session`，维护 `/api/delegated`（支持 `fromDevice` 过滤供协调方重连恢复），并在目标断开时自动结束会话；移动端目标在应用 UI 可用时可自动打开控制页，纯后台不可用；会话持久化尚未完成。

运行方式、鉴权与完整 API 见 [`docs/agent-server.md`](agent-server.md)。从 `rustdevice-server` 根目录执行 `cargo build --release` 后，运行 `target/release/rustdevice-agent-server --bind 0.0.0.0 --port 21122 --token <token>`；只构建中枢可用 `cargo build --release --bin rustdevice-agent-server`。中枢默认要求 Bearer token；非 loopback 绑定必须显式配置 token。DSH Web 中继入口也使用该 token 换取 HttpOnly 中转 cookie；应像服务器凭据一样保管，并在公网前加 TLS/WireGuard。

## 构建

```bash
cd rustdevice-server
cargo build --release
```

产物：

- `target/release/hbbs`：ID/会合服务器；
- `target/release/hbbr`：中继服务器；
- `target/release/rustdesk-utils`：命令行工具；
- `target/release/rustdevice-agent-server`：21122 设备代理与 DSH/控制中枢（`--bind`、`--port`、`--token`，默认端口 21122）。

Docker、systemd、deb 等部署资产沿用上游结构（`docker/`、`systemd/`、`debian/`）。Docker 镜像名仍沿用 RustDesk 的发布流程；若发布自己的镜像，请按自己的仓库地址替换 `docker-compose.yml` 中的 `image` 字段。

> 编译注意：`src/database.rs` 使用 `sqlx::query!` 编译期检查 SQL，`.env` 中的 `DATABASE_URL=sqlite://./db_v2.sqlite3` 指向工作区附带的 `db_v2.sqlite3`。这个文件是**编译期依赖**，不要删除；运行期数据库路径由 `DB_URL` 控制（默认 `./db_v2.sqlite3`，不存在时会自动创建）。

## 运行

常用端口：

| 端口 | 协议 | 服务 | 用途 |
| --- | --- | --- | --- |
| 21115 | TCP | hbbs | NAT 类型测试 |
| 21116 | UDP/TCP | hbbs | ID 会合、打洞 |
| 21117 | TCP | hbbr | 中继 |
| 21118/21119 | TCP | hbbs/hbbr | Web 客户端/WebSocket |
| 21122 | TCP | rustdevice-agent-server | 设备代理、委派控制信号与 DSH Web 中继 |

`hbbs` 与 `hbbr` 支持命令行参数、环境变量和 `.env`/配置文件。例如：

```bash
./hbbs -r relay.example.com:21117
./hbbr
```

`rustdevice-agent-server` 使用自己的参数与环境变量，不读取 `hbbs`/`hbbr` 的 `.env` 配置：

```bash
RUSTDEVICE_AGENT_TOKEN='change-this-secret' ./target/release/rustdevice-agent-server \
  --bind 0.0.0.0 --port 21122
```

密钥默认在首次启动时生成（`id_ed25519` / `id_ed25519.pub`）。客户端填写服务器地址与公钥即可接入。

## 验证状态

服务端本次只做了品牌、文档与控制台标题改动，没有修改会合/中继逻辑。`hbbs`/`hbbr` 已在本机 release 构建并运行（21116/21117/21118/21119），`agent-server` 已构建并运行于 21122；本地启动 `hbbs` 时使用独立 HOME（`../.toolchain/server-home`）避免与客户端共用配置。`rustdevice-server/` 已初始化为独立 git 仓库（`main`），`.gitignore` 排除 `target/`、本地 `db*`、运行期密钥等；`db_v2.sqlite3` 是本机编译期依赖，保留在工作区但不提交。

新增的 `agent-server` 使用 crates.io 依赖，已用 `rustdevice-dev` 中的 GCC 作为链接器完成 `cargo check` / `cargo build`；扩展后的 `scripts/smoke.mjs` 通过真实 WebSocket 客户端和 HTTP 调用验证了客户端注册、DSH 注册、设备列表、控制信号转发、`started`/`ended` 通知、`/api/delegated` 与 `fromDevice` 过滤、目标断开清理与 `failed` 结果。客户端和气泡 UI 的验证情况见根 README 与客户端文档。
