# gpg-agent-forward

让远端 Linux 主机借用 Windows 上 `gpg-agent` 里的 OpenPGP 私钥签名，例如插在 Windows 上的
YubiKey。私钥不离开 Windows，也不用 ssh 签名。

## 为什么需要一个中继

Windows 没有 `AF_UNIX`。libassuan 用回环 TCP 加一段 16 字节 nonce 来模拟 agent 的 socket：

- socket 文件（默认 `%LOCALAPPDATA%\gnupg\S.gpg-agent.extra`）里是 ASCII 十进制端口号、一个换行，
  然后是 16 字节原始 nonce
- 客户端必须连上那个回环端口，并把 nonce 作为首字节发出去，否则 agent 直接断开

`ssh -R` 只能转发 TCP，做不了这个握手。所以 Windows 侧需要一个中继进程：

```
远端 Linux 主机                          Windows 主机
gpg                                      ssh.exe
 |  连接 agent-socket 路径               |  拨 127.0.0.1:29173
 v                                       v
sshd  ========= ssh 隧道 (-R) ========>  relay (gpg-agent-forward serve)
                                           |  读 socket 文件, 拨号, 重放 nonce
                                           v
                                         gpg-agent  ->  YubiKey
```

- sshd 把 `-R` 的路径发布成远端的一个 unix socket（OpenSSH 的 stream-local 转发），远端 `gpg`
  连的就是它
- 默认每个会话有自己的远端 `GNUPGHOME` 与 agent socket，别的会话与主机自己的 agent 不受影响
- 中继每个连接都重读 socket 文件，所以 agent 重启（换了端口与 nonce）之后隧道依然可用
- 只转发 agent 的 extra socket。GnuPG 为这种远端转发场景专门提供它：允许签名与解密，拒绝导入、
  导出、删除与生成密钥，也拒绝预置口令
- 口令提示与刷卡确认仍然出现在 Windows 桌面上，PIN 不过 SSH 链路

## 要求

Windows（运行 `gpg-agent-forward` 的一侧）：

- Windows 10 及以上，带 OpenSSH 客户端（`ssh.exe`）
- GnuPG 已安装，`gpg-agent` 在运行，extra socket 文件存在（`doctor` 可以检查）
- `gpg-agent-forward` 与 `ssh.exe` 必须是同一个用户：中继在 Windows 上只接受本用户 ssh 客户端的连接

远端：

- Linux，`gpg` 与 `gpgconf` 在 `PATH` 里
- sshd 支持 stream-local 转发（OpenSSH 6.7 及以上），且没有用 `AllowStreamLocalForwarding` 或
  `PermitOpen` 把它禁掉
- 共享 socket 模式的预检另需 `python3`、`python` 或 `perl` 其一；都没有时退回 sshd 那条路
  （那条路从不删除，判不出结论时拒绝），详见[共享 socket 模式](#共享-socket-模式)
- 共享模式要求目标路径上没有别的 agent 在监听；远端自己跑着 `gpg-agent` 时先停掉它：

```
gpgconf --kill gpg-agent
echo no-autostart >> ~/.gnupg/gpg.conf
```

## 构建

需要 Go 1.26 及以上（见 `go.mod`），唯一的第三方依赖是 `golang.org/x/sys`。

```
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" \
  -o dist/gpg-agent-forward-windows-amd64.exe ./cmd/gpg-agent-forward
```

测试在任何平台都能跑：`go test ./...`（要用到 `ssh`、`unshare` 之类条件的用例，缺条件时跳过）。

提交前检查用 pre-commit：`pre-commit install` 装好钩子后，每次提交会自动跑 `.pre-commit-config.yaml` 里的检查；想先全量跑一遍用 `pre-commit run --all-files`。

## 用法

### `ssh`

在 Windows 上开一个带转发的会话：

```
gpg-agent-forward ssh dev@build-box.example
```

默认是**会话隔离模式**：在远端建一个指向真 gpg home 的随机 `GNUPGHOME` 符号链接，由 `gpgconf`
算出会话专属 socket 路径，把 `-R` 绑到那里。会话里的 `gpg` 由 `GNUPGHOME` 找到转发 agent；
会话结束或断线时链接与 socket 被清掉，别的会话与主机自己的 agent 不受影响。它只在经本工具
启动的 shell/命令里可见，`sudo` 默认会清掉 `GNUPGHOME`。

```
ssh -R <会话 socket 路径>:127.0.0.1:<port> ...
```

会话里的签名请求就落在这个 socket 上：

```
dev@build-box:~$ git commit -S -m "..."
```

要退回主机自己的 agent socket（共享模式），显式关掉会话隔离：

```
gpg-agent-forward ssh --ephemeral=false dev@build-box.example
gpg-agent-forward ssh --remote-socket /run/user/1000/gnupg/S.gpg-agent.extra dev@build-box.example
```

共享模式占用的是主机上唯一的名字，所以会先做[共享 socket 模式的预检](#共享-socket-模式)；
`--skip-remote-check` 也只在这个模式里有效。

本工具自己的选项从 ssh 参数里挑出来，其余参数原样透传并保持顺序；和 ssh 一样，选项可以跟在主机后面
（重排区一直持续到远端命令开始为止），远端命令开始之后的参数一律属于远端命令——里面出现 `--port`
之类的名字也不会被挑走；`--` 之后的全是 ssh 的：

```
gpg-agent-forward ssh -p 2222 dev@build-box.example
gpg-agent-forward ssh --remote-socket /run/user/1000/gnupg/S.gpg-agent.extra dev@build-box.example
gpg-agent-forward ssh --ephemeral=false --skip-remote-check dev@build-box.example
gpg-agent-forward ssh -- -o ProxyJump=bastion dev@build-box.example
```

### `serve`

前台运行中继。启动时就会解析 socket 文件，文件不对立刻报错，而不是拖到每次连接都失败。

```
gpg-agent-forward serve --socket-file "%LOCALAPPDATA%\gnupg\S.gpg-agent.extra" --port 29173 --idle 15m
```

`--idle` 到期且没有连接在用就退出，退出码 0。`ssh` 会话用的中继不走这条路：它禁用闲置退出，生命
周期跟着会话。

### `ensure`

中继没在跑就起一个（用给定的 `--idle`），然后返回；已经在跑，而且转发的是同一个 socket 文件，就
什么都不做。

### `doctor`

自检，不需要 gpg，也不需要远端主机：

```
gpg-agent-forward doctor
```

报告 socket 文件能否解析、agent 握手能否完成、Windows 上的对端策略是否真的在生效、以及端口上坐着
的是谁（空闲、还是本 socket 文件的中继、还是别的东西）。非 Windows 上没有对端策略可谈，这一项报
`n/a`。

### 选项

| 选项 | 适用的子命令 | 说明 |
| --- | --- | --- |
| `--socket-file PATH` | `serve` `ensure` `ssh` `doctor` | Windows gpg-agent socket 文件，默认 `%LOCALAPPDATA%\gnupg\S.gpg-agent.extra` |
| `--port N` | 全部 | 中继监听的端口，默认 `29173` |
| `--idle DURATION` | `serve` `ensure` | 无连接这么久后退出，默认 `15m`，`0` 表示不退出；`ssh` 接受该选项但忽略它 |
| `--remote-socket PATH` | `ssh` | 共享模式：在远端创建的 socket 路径（隐含 `--ephemeral=false`） |
| `--ephemeral` | `ssh` | 会话隔离模式（默认）；`--ephemeral=false` 改用主机自己的 agent socket |
| `--skip-remote-check` | `ssh` | 仅共享模式：预检得不出结论时仍然起会话 |

共享模式的远端路径不猜：它取决于远端 uid 和自定义 homedir，猜错会让 gpg 用远端密钥签名却像是成功，
所以不给 `--remote-socket` 时直接问远端的 `gpgconf`。会话隔离模式同样用 `gpgconf` 算路径，只是
`GNUPGHOME` 换成了本会话的随机链接。

## 会话隔离（默认）

GnuPG 按传给 `GNUPGHOME` 的路径字符串算 socket 目录的哈希，所以随机链接名会让
`gpgconf --list-dirs agent-socket` 给出不同的路径，而文件仍通过链接读写真 home。链接放在
可写的 `$XDG_RUNTIME_DIR`，否则用 `gpgconf` 报告的 socket 目录。

如果 `gpgconf` 仍把自定义 homedir 的 socket 放进真 home（例如没有可用的 `/run/user/<uid>`），
准备命令会拒绝，此时用 `--ephemeral=false` 退回共享模式。

注意：只在经本工具启动的 shell/命令里有效；另一个终端、cron、systemd user service 看不到。
会话值在启动登录 shell 之前设置；如果远端 shell 的启动文件自己 `export GNUPGHOME` 或改了
`XDG_RUNTIME_DIR`，会覆盖它，那种环境请改用共享模式或把这类设置挪出登录脚本。

## 共享 socket 模式

显式加上 `--ephemeral=false` 或 `--remote-socket` 才走这个模式。只有这时才需要下面的预检；默认的
会话隔离模式不碰主机上的旧路径。

远端路径上如果留着上一次会话的 socket 文件，它挡着 bind，下一个会话就起不来。所以会话开始前要弄清
楚那个路径的现状。

判断依据是远端主机自己的连接，而不是读它的 socket 表：socket 表只描述一个网络命名空间，别的命名
空间里的监听者（例如共享目录上的容器 agent）在读表时两边都不出现，会被当成残留删掉。

检查先问路径上是什么，只用 shell 内建命令：不存在就是健康；不是 socket、不可写都拒绝，什么都不动
（写权限是连接这个判定成立的前提）。可写的 socket 才进入分类，分类有两条路。

**先走远端用户域**：一段小脚本用主机上有的解释器（`python3`、`python`、`perl`，取第一个能答话的）
去连那个路径，连接的结果就是判定：

- 连接被拒（`ECONNREFUSED`）：没人监听，是残留，删除——删除是在同一条远端命令里先重新分类、
  确认仍是"被拒"才动手的，判定与删除之间被绑上的路径不会被删
- 路径已经不在了（`ENOENT`）：健康，直接起会话
- 连接被接受，无论随后沉默、答话还是直接结束：有监听者，会话停下
- 别的错误：判不了，拒绝

从用户域连是有意的：远端 `gpg` 就是这样连过去的，这个答案才是它关心的事；而 sshd 域在加固的主机上
可能连不了自己绑的 socket（Fedora 的 SELinux 就不允许 `sshd_session_t` 连 `sshd_session_t` 的 socket），
而退回路径恰恰要 sshd 那么做。

**主机上没有任何解释器时**才退回让 sshd 自己连：先用阳性对照证明这条连接上 stream-local 连接本来
就是允许的（对照 socket 是检查自己的，用完即删），再让 sshd 连被测路径。连接沉默地保持住就是有
监听者，会话停下；这条退路**不做任何删除**——对照只能证明"sshd 连得上它自己绑的 socket"，而一个
"sshd 的域被策略拦下的 connect"和"没人监听"在这端同样以连接结束呈现，分不开就不能删。遇到连接
结束时它报"判不了"，由 `--skip-remote-check` 决定要不要继续。

预检做不成或分不出（问不到主机，主机答不了，sshd 那条退路分不开"没人监听"与"被策略拒绝"）一律
拒绝，不猜。`--skip-remote-check` 只覆盖这种情况，也就是检查根本没有结论的时候；路径自身给出的
结论（有监听者、不是 socket、删不掉的残留）不会被这个开关推翻。不可写也不能跳过：能连一下看有
没有人应答，前提正是对这个路径有写权限，没有它，被拒的连接和没人监听就是同一个现象，这时该做
的是换一个路径（`--remote-socket`），而不是硬来。

路径的字节以八进制转义下发到远端，不上命令行：远端登录 shell 可能是 csh 或 tcsh，它连单引号里也做
历史展开，路径里的 `!`、`$`、反引号或 `~` 会让命令什么都不跑。

## 安全模型

- **只监听回环**：中继拒绝非回环的监听地址，也拒绝主机名，因为解析结果会被 `hosts` 之类的文件左右
- **对端校验（仅 Windows）**：回环端口本身不说明谁在连，所以每个连接都要求对端是同一个用户的
  `ssh.exe`。对端 pid 取自系统 TCP 表，不是客户端自报的值，再按进程映像路径与 token 里的 SID 判定。
  这是补偿控制，真正的信任边界仍是 agent 的 nonce 文件
- **身份锁**：中继在每用户私有目录里持一把排他锁，并用旁边的元数据文件记下自己转发的是哪个 socket
  文件。调用方靠这把锁证明端口上坐着的是本工具的中继，而不是恰好占着端口的外来进程。拿不到锁一律
  按没有中继处理，绝不放行
- **会话隔离（默认）**：每个会话的 `GNUPGHOME` 与 agent socket 路径都不同，退出或断线时清掉；
  只在会话内可见是这个边界的另一面
- **extra socket 的边界**：导入、导出、删除、生成密钥与预置口令都被 agent 拒绝
- **PIN 不过链路**：口令提示与刷卡确认都留在 Windows 桌面

## 排查

先跑 `gpg-agent-forward doctor`。另外几个常见的拦路虎：

- 默认模式报自定义 homedir 的 socket 会落在真 home 里（例如远端没有可用的 `/run/user/<uid>`）：
  `gpgconf` 在这种环境里无法给出会话专属路径，改用 `--ephemeral=false` 退回共享模式
- 端口上已经有一个为别的 socket 文件服务的中继：报错会写明是哪个文件，先结束那个进程再起
- 会话中途报 `the relay on ... cannot be confirmed as this session's own`：端口上的监听者已经不能
  证明确是本会话的中继（本会话的中继死了，端口被别的调用的中继或外来进程占着），会话被主动结束，
  免得 gpg 静默跟随错误的 agent；按报错里的两步处置（结束那个进程，或换 `--port` 重开会话）
- 共享模式下远端路径被远端自己的 agent 占着：报错里带着停 agent 的两条命令

## 许可证

MIT，见 [LICENSE](LICENSE)。

发布的二进制里静态链接了 `golang.org/x/sys`（BSD-3-Clause，Copyright 2009 The Go Authors），它是
本项目唯一的第三方依赖。BSD-3-Clause 要求再分发二进制时给出它的版权声明与许可条款，随二进制一起
发布的 [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) 就是这段文本。
