package cli

import (
	"context"
	cryptorand "crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"
)

// sshFlagTakesValue: 会吃掉下一个参数的ssh选项, 不必穷尽.
// 漏掉一条会让该选项的值被当成目标主机.
var sshFlagTakesValue = map[byte]bool{
	'B': true, // 绑定接口
	'b': true, // 绑定地址
	'c': true, // 加密算法
	'D': true, // 动态转发
	'E': true, // 日志文件
	'e': true, // 转义字符
	'F': true, // 配置文件
	'I': true, // pkcs11提供者
	'i': true, // 私钥文件
	'J': true, // 跳板机
	'L': true, // 本地转发
	'l': true, // 登录名
	'm': true, // MAC算法
	'O': true, // 控制命令
	'o': true, // 选项
	'P': true, // 标签
	'p': true, // 端口
	'Q': true, // 查询
	'R': true, // 远程转发
	'S': true, // 控制路径
	'W': true, // netcat主机:端口
	'w': true, // tun设备
}

// sshFlagDroppedForQuery: 不能带进探测连接的单字母选项.
// `-N`和`-f`会让远端命令跑不起来, `-t`会索要pty把回答变成交互输出,
// 控制类选项会改变连接的建立方式, 转发会与中继自己的`-R`撞车.
// `-o`的长拼写不在这里判断, 详见 `sshOptionDroppedForQuery`.
var sshFlagDroppedForQuery = map[byte]bool{
	'B': true, 'b': true, 'D': true, 'L': true, 'R': true, 'W': true, 'w': true,
	'f': true, 'N': true, 'M': true, 'S': true, 'O': true, 'n': true, 't': true,
}

// sshOptionDroppedForQuery: 表里的关键字用ssh比较时的小写拼写.
// 转发类关键字是`-R`/`-L`/`-D`的另一条路: 探测连接自己建转发会绑上正要检查的路径, 查询就把
// 主机判成忙, 于是每次都被拒绝.
// 丢弃而非覆盖: ssh对标量取先读到的值, 本包后写的挤不掉; 清理由sshCommandArgs写在用户参数之前
// (详见 `sshCommandArgs`), 用户的`-o ClearAllForwardings=no`盖不过它; forward逐条追加, 后加的
// 也挤不掉; 其余关键字改变连接做什么: 用户的命令, `ForkAfterAuthentication`, 强制tty.
var sshOptionDroppedForQuery = map[string]bool{
	"remoteforward":           true,
	"localforward":            true,
	"dynamicforward":          true,
	"forkafterauthentication": true,
	"remotecommand":           true,
	"clearallforwardings":     true,
	"requesttty":              true,
}

// sshOptionKey: 取出`-o`参数设置的关键字, 小写.
// ssh不要求"Key=Value"拼写: 关键字前依次跳过空白, 一个等号和空白, 关键字在第一个等号或空白处结束,
// 所以`-o "RemoteForward /a:/b"`与`-o "=RemoteForward=/a:/b"`都等价于`-o RemoteForward=/a:/b`.
// 只跳一个等号: 两个时ssh什么都不设, 这里返回空关键字, 原样放过.
func sshOptionKey(option string) string {
	option = strings.TrimLeft(option, sshOptionWhitespace)
	option = strings.TrimPrefix(option, "=")
	option = strings.TrimLeft(option, sshOptionWhitespace)
	if i := strings.IndexFunc(option, func(r rune) bool {
		return r == '=' || strings.ContainsRune(sshOptionWhitespace, r)
	}); i >= 0 {
		option = option[:i]
	}
	return strings.ToLower(option)
}

// sshOptionWhitespace: ssh自己的选项解析器按C locale的`isspace()`读的空白, 只有这六个字符.
const sshOptionWhitespace = " \t\n\v\f\r"

// sshClearAllForwardings: 排在最前, 连配置文件里的转发一起清, 兼作过滤器认不出的拼写的兜底.
const sshClearAllForwardings = "ClearAllForwardings=yes"

// ParseSSHArgs: 拆出目标主机, 以及值得复用给第二条连接的flag子集.
// 不在目标主机处停下解析: ssh会重排参数, 选项可以跟在主机后面 (`ssh host -p 2222`).
// 一种选项的每种拼写都丢掉: 表里的字母, `-o`设的关键字 (附着/分开/带前导`=`都算), 以及`--option`.
func ParseSSHArgs(args []string) (destination string, connFlags []string, err error) {
	found := false
	for i := 0; i < len(args); {
		a := args[i]

		if a == "--" {
			if i+1 >= len(args) {
				return "", nil, errors.New("ssh: no destination given")
			}
			if !found {
				destination, found = args[i+1], true
			}
			return destination, connFlags, nil
		}
		if a == "" || a == "-" || a[0] != '-' {
			if !found {
				destination, found = a, true
				i++
				continue
			}
			return destination, connFlags, nil
		}

		// `--option`是`-o`的GNU式拼写 (ssh自己会拒掉它), 这里照样读它的值:
		// 关键字要和其他选项一样被过滤, 更要紧的是别让`--option K=V host`把K=V当成主机.
		if a == "--option" || strings.HasPrefix(a, "--option=") {
			separate := a == "--option"
			value := strings.TrimPrefix(a, "--option=")
			if separate && i+1 < len(args) {
				value = args[i+1]
			}
			if !sshOptionDroppedForQuery[sshOptionKey(value)] {
				connFlags = append(connFlags, a)
				if separate && i+1 < len(args) {
					connFlags = append(connFlags, value)
				}
			}
			if separate {
				i += 2
				continue
			}
			i++
			continue
		}

		group := a[1:]
		consumedNext := false
		for j := 0; j < len(group); j++ {
			c := group[j]
			keep := !sshFlagDroppedForQuery[c]

			if !sshFlagTakesValue[c] {
				if keep {
					connFlags = append(connFlags, "-"+string(c))
				}
				continue
			}
			attached := group[j+1:]
			// `-o`按它设置的关键字取舍, 不按字母.
			if c == 'o' {
				value := attached
				if value == "" && i+1 < len(args) {
					value = args[i+1]
				}
				if sshOptionDroppedForQuery[sshOptionKey(value)] {
					keep = false
				}
			}
			if attached != "" {
				if keep {
					connFlags = append(connFlags, "-"+string(c)+attached)
				}
			} else {
				consumedNext = true
				if keep && i+1 < len(args) {
					connFlags = append(connFlags, "-"+string(c), args[i+1])
				}
			}
			break
		}
		if consumedNext {
			i += 2
			continue
		}
		i++
	}
	if !found {
		return "", nil, errors.New("ssh: no destination given")
	}
	return destination, connFlags, nil
}

// parseRemoteSocketOutput: 只接受唯一的绝对路径.
// 登录横幅或shell报错会混进`gpgconf --list-dirs agent-socket`的输出,
// 挑错路径会让gpg用上远端自己的agent, 静默地用错误密钥签名.
func parseRemoteSocketOutput(out string) (string, error) {
	var found []string
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "/") {
			continue
		}
		if strings.ContainsAny(line, " \t") {
			continue // 此处路径不会含空白字符
		}
		found = append(found, line)
	}
	switch len(found) {
	case 0:
		return "", fmt.Errorf("remote host did not report an agent socket path")
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("remote host reported %d candidate socket paths: %v", len(found), found)
	}
}

type SSHQueryRunner func(args []string) (string, error)

// 向远端询问agent socket路径,不假定uid或目录布局
func DiscoverRemoteSocket(sshArgs []string, run SSHQueryRunner) (string, error) {
	args, err := sshCommandArgs(sshArgs, "gpgconf --list-dirs agent-socket")
	if err != nil {
		return "", err
	}
	out, err := run(args)
	if err != nil {
		return "", fmt.Errorf("querying the remote host for its agent socket: %w", err)
	}
	return parseRemoteSocketOutput(out)
}

type SSHCommandRunner func(sshArgs []string, remoteCommand string) (string, error)

// 单引号是唯一无法出现在单引号串内的字符,只能闭合,转义,再重开
func shellQuoteSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// octalEscapes: 把s的每个字节变成三位八进制转义, 结果里没有s的任何字节, 用作远端printf的格式串;
// 用八进制不用\xHH, 因为远端printf按POSIX读回\NNN.
// 远端用户的登录shell在sh之前解析命令行, 而csh/tcsh连单引号内也做历史展开: 路径里的"!"会让
// 命令报"Event not found"而什么都不跑; 引号救不了 (美元符号, 反引号, 波浪号同样是特殊字符,
// 也都是路径的合法字节), 只能不让路径的字节上命令行; 也让ssh对`-R`的百分号展开无事可做.
func octalEscapes(s string) string {
	var b strings.Builder
	b.Grow(len(s) * 4)
	for i := 0; i < len(s); i++ {
		fmt.Fprintf(&b, `\%03o`, s[i])
	}
	return b.String()
}

// remoteShCommand: 把脚本行拼成一条远端命令. sh -c只保证脚本体的解释器:
// 外层命令sshd已交给登录shell, 可能是csh, 详见`octalEscapes`.
func remoteShCommand(lines ...string) string {
	return "sh -c " + shellQuoteSingle(strings.Join(lines, " "))
}

// remoteOctalGuard: 证明外层登录shell能读八进制转义; 不能时执行fail.
func remoteOctalGuard(fail string) string {
	return `[ "$(printf '\134')" = '\' ] || { ` + fail + `; };`
}

// remoteDecodePath: 在远端把八进制转义还原成值; 路径的字节不上命令行.
func remoteDecodePath(p string) string {
	return "$(printf " + shellQuoteSingle(octalEscapes(p)) + ")"
}

// remotePathPrelude: 解码path到$p, 供只用shell内建的远端命令共用.
func remotePathPrelude(path string) []string {
	return []string{
		remoteOctalGuard(`echo ` + socketUnknownMarker + `; exit 0`),
		"p=" + remoteDecodePath(path) + ";",
		`[ -n "$p" ] || { echo ` + socketUnknownMarker + `; exit 0; };`,
	}
}

// 远端socket预检问一件事: sshd将要绑定的路径上有没有东西在监听; 判成"没有"判错会删掉在用的socket.
// 证据是主机自己对路径发起的连接, 不是读socket表: 表只描述一个网络命名空间, 别的命名空间的
// 监听者读不到, 会被当成残留删掉.
// 删除只有一个入口: 用户域的连接被拒, 且删除命令同一趟里重验 (详见`remoteSocketReclaim`);
// 连上之后的任何结局、sshd转发那条退路、判不了, 都不删.
const (
	// socketAbsentMarker: 路径上什么都没有; 标记都按整行匹配, 登录横幅里的普通词不算判定.
	socketAbsentMarker = "gpg-agent-forward-socket-absent"
	// socketUnwritableMarker: 有东西在, 本用户不可写.
	socketUnwritableMarker = "gpg-agent-forward-socket-unwritable"
	// socketNotASocketMarker: 可写但不是socket.
	socketNotASocketMarker = "gpg-agent-forward-socket-notasocket"
	// socketSocketMarker: 可写的socket在; 有没有东西应答, 由分类那步的连接去问.
	socketSocketMarker = "gpg-agent-forward-socket-socket"
	// socketUnknownMarker: 主机答了, 但没有可用的判定行.
	socketUnknownMarker = "gpg-agent-forward-socket-unknown"
	// socketReclaimedMarker和socketStuckMarker: 删除的两种结果, 文件已删掉或还在.
	socketReclaimedMarker = "gpg-agent-forward-socket-reclaimed"
	socketStuckMarker     = "gpg-agent-forward-socket-stuck"
	// socketConnectNoneMarker: 远端没有可用的解释器, 分类退回sshd转发那条路.
	socketConnectNoneMarker = socketConnectPrefix + socketConnectNoneWord
)

// 分类命令的结果词与标记: 解释器只打印结果词, 前缀由shell脚本统一加,
// 于是标记名只在这里拼一次, 解析与生成不会各写一份.
const (
	// socketConnectPrefix: 连接判定的标记前缀, 后接解释器打印的结果词.
	socketConnectPrefix = "gpg-agent-forward-connect-"
	// socketConnectNoneWord: 没找到解释器.
	socketConnectNoneWord = "none"
	// socketConnectRefusedWord: 连接被拒 (ECONNREFUSED), 没人监听; 唯一授权删除的判定.
	socketConnectRefusedWord = "refused"
	// socketConnectAbsentWord: 路径已经不在了 (ENOENT), 形态检查与这里之间的窗口.
	socketConnectAbsentWord = "absent"
	// socketConnectHeldWord: 连上之后一直不答话; 不说话的监听者就是这样, gpg-agent即是.
	socketConnectHeldWord = "held"
	// socketConnectSpokeWord: 连上且答了话, 对面有东西可对话.
	socketConnectSpokeWord = "spoke"
	// socketConnectClosedWord: 连上后没答话就结束; 能连上就证明有东西接受过连接, 与"有监听者"同等对待.
	socketConnectClosedWord = "closed"
	// socketConnectOtherWord: 以别的错误结束, 后接errno; 判不了.
	socketConnectOtherWord = "other"
)

// remoteSocketForm: 一条远端命令, 只用shell自己的测试报告path上是什么.
// 不存在是健康情况 (指向不存在目标的符号链接同理); 不可写与非socket都拒绝且不动;
// 可写的socket才交给连接去分类. 路径在脚本里解码, 不上命令行 (详见`octalEscapes`).
func remoteSocketForm(path string) string {
	lines := remotePathPrelude(path)
	lines = append(lines,
		`if [ ! -e "$p" ]; then echo `+socketAbsentMarker+`;`,
		`elif [ ! -w "$p" ]; then echo `+socketUnwritableMarker+`;`,
		`elif [ ! -S "$p" ]; then echo `+socketNotASocketMarker+`;`,
		`else echo `+socketSocketMarker+`; fi`,
	)
	return remoteShCommand(lines...)
}

// remoteSocketRemove: 一条远端命令删掉path并报告结果; rm自己的状态就是判定.
func remoteSocketRemove(path string) string {
	lines := remotePathPrelude(path)
	lines = append(lines,
		`if rm -f -- "$p" 2>/dev/null; then echo `+socketReclaimedMarker+`; else echo `+socketStuckMarker+`; fi`,
	)
	return remoteShCommand(lines...)
}

// remoteSocketReclaim: 一条远端命令, 在同一趟里重新确认path上没有监听者, 是才删.
// 判定与删除分成两条命令, 两次之间的窗口就是删掉一个刚被绑上的活socket的机会;
// 重验与rm在同一个shell进程里前后脚执行, 窗口缩到最小. 只有"连接被拒"会走到rm.
func remoteSocketReclaim(path string) string {
	lines := remotePathPrelude(path)
	lines = append(lines, socketConnectProbeLines(socketProbeSeconds())...)
	lines = append(lines,
		`[ -n "$m" ] || m=`+socketConnectNoneWord+`;`,
		`printf '`+socketConnectPrefix+`%s\n' "$m";`,
		`[ "$m" = `+socketConnectRefusedWord+` ] || exit 0;`,
		`if rm -f -- "$p" 2>/dev/null; then echo `+socketReclaimedMarker+`; else echo `+socketStuckMarker+`; fi`,
	)
	return remoteShCommand(lines...)
}

// remoteSocketConnect: 让远端用户域里的解释器去连path, 按结果打印标记行.
// 连接者是用户域而不是sshd: 远端gpg本来就是用户域连过去的, 而sshd域在SELinux
// 这类加固下连不了它自己绑的socket. 一个解释器都找不到时打none, 调用方退回sshd转发.
func remoteSocketConnect(path string) string {
	lines := remotePathPrelude(path)
	lines = append(lines, socketConnectProbeLines(socketProbeSeconds())...)
	lines = append(lines,
		`[ -n "$m" ] || { echo `+socketConnectNoneMarker+`; exit 0; };`,
		`printf '`+socketConnectPrefix+`%s\n' "$m";`,
	)
	return remoteShCommand(lines...)
}

// socketConnectProbeLines: 让主机上第一个可用的解释器连$p, 结果词留在$m; 一个都没有时$m为空.
// 结果词只由解释器打印, 前缀由调用方统一加.
func socketConnectProbeLines(seconds string) []string {
	return []string{
		`for i in python3 python perl; do`,
		`c=$(command -v "$i" 2>/dev/null) || continue;`,
		`case "$i" in perl) m=$("$c" -e ` + shellQuoteSingle(perlSocketConnect) + ` "$p" ` + seconds + ` 2>/dev/null);;`,
		`*) m=$("$c" -c ` + shellQuoteSingle(pythonSocketConnect) + ` "$p" ` + seconds + ` 2>/dev/null);; esac;`,
		`[ -n "$m" ] && break;`,
		`done;`,
	}
}

func socketProbeSeconds() string {
	return strconv.FormatFloat(socketProbeReadTimeout.Seconds(), 'f', 2, 64)
}

// pythonSocketConnect: 解释器体, 远端命令是单行, 所以用exec配\n把结构写全.
// 体里只用双引号: 外层shell引用靠单引号, 混用会让引号逐层翻倍.
// connect的失败靠异常读errno; 读用超时区分被持有与没答话就结束; 全程不发送任何字节.
// errno为None的一档 (socket.timeout等) 归一成0: 结果词永远带数字, 解析端不必认第二种拼写.
var pythonSocketConnect = "exec('" + strings.Join([]string{
	`import errno,socket,sys`,
	`p=sys.argv[1]`,
	`s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)`,
	`s.settimeout(float(sys.argv[2]))`,
	`try:`,
	` s.connect(p)`,
	`except Exception as e:`,
	` n=getattr(e,"errno",None) or 0`,
	` print("` + socketConnectRefusedWord + `" if n==errno.ECONNREFUSED else "` + socketConnectAbsentWord + `" if n==errno.ENOENT else "` + socketConnectOtherWord + `-%s"%n)`,
	` sys.exit(0)`,
	`try:`,
	` d=s.recv(64)`,
	` print("` + socketConnectSpokeWord + `" if d else "` + socketConnectClosedWord + `")`,
	`except Exception as e:`,
	` print("` + socketConnectHeldWord + `" if isinstance(e,socket.timeout) else "` + socketConnectOtherWord + `-%s"%(getattr(e,"errno",None) or 0))`,
}, `\n`) + "')"

// perlSocketConnect: 上面那条的perl版本, 同样的结果词; sysread返回undef是读错误而非结束.
var perlSocketConnect = `use Socket;use Errno qw(ECONNREFUSED ENOENT);use IO::Select;socket(S,PF_UNIX,SOCK_STREAM,0) or do{print("` + socketConnectOtherWord + `-".(0+$!)."\n");exit 0};if(connect(S,sockaddr_un($ARGV[0]))){my $sel=IO::Select->new(\*S);if($sel->can_read($ARGV[1])){my $n=sysread(S,my $b,64);print(defined($n)?($n>0?"` + socketConnectSpokeWord + `\n":"` + socketConnectClosedWord + `\n"):"` + socketConnectOtherWord + `-".(0+$!)."\n");}else{print("` + socketConnectHeldWord + `\n");}}else{my $e=0+$!;print($e==ECONNREFUSED?"` + socketConnectRefusedWord + `\n":$e==ENOENT?"` + socketConnectAbsentWord + `\n":"` + socketConnectOtherWord + `-$e\n");}`

// socketForm: 一次性远端命令在路径上看到的结果.
type socketForm int

const (
	// formUnknown: 主机答了, 但没有可用的判定行; 路径仍属未知, 不能删.
	formUnknown socketForm = iota
	// formAbsent: 路径上什么都没有.
	formAbsent
	// formUnwritable: 路径上有东西, 本用户不可写.
	formUnwritable
	// formNotASocket: 路径上可写但不是socket.
	formNotASocket
	// formSocket: 路径上是可写的socket; 有没有应答由分类决定.
	formSocket
)

// parseSocketForm: 读form命令打出的那一行判定.
// 不是任何标记的内容 (没有输出, 横幅, 主机跑了别的) 都算formUnknown.
func parseSocketForm(out string) socketForm {
	for _, line := range strings.Split(out, "\n") {
		switch strings.TrimSpace(line) {
		case socketAbsentMarker:
			return formAbsent
		case socketUnwritableMarker:
			return formUnwritable
		case socketNotASocketMarker:
			return formNotASocket
		case socketSocketMarker:
			return formSocket
		case socketUnknownMarker:
			return formUnknown
		}
	}
	return formUnknown
}

// socketConnectVerdict: 用户域分类命令给出的判定.
type socketConnectVerdict int

const (
	// connectNoVerdict: 解释器不可用 (`none`), 或输出里没有任何结果词行; 调用方退回sshd转发那条路.
	connectNoVerdict socketConnectVerdict = iota
	// connectRefused: 连接被拒, 没人监听.
	connectRefused
	// connectAbsent: 路径已经不在了, 形态检查与分类之间的窗口.
	connectAbsent
	// connectHeld: 连上之后一直不答话; 不说话的监听者就是这样, gpg-agent即是.
	connectHeld
	// connectSpoke: 连上且答了话, 对面有东西可对话.
	connectSpoke
	// connectClosed: 连上后没答话就结束, 与sshd那条路的判决同义.
	connectClosed
	// connectOther: 以别的错误结束, 判不了; errno随之带回.
	connectOther
)

// parseSocketConnectVerdict: 读分类命令打出的标记行, 整行匹配, 认不出的行 (横幅, 主机跑了别的) 都不算判定.
// 标记前缀在而结果词认不出来时按`connectOther`收下: 检查确实收到了回答, 只是读不懂; 降级成
// "没有解释器"会让调用方改走另一条分类, 那是给"没问成"准备的, 不该接手一个看不懂的回答.
// 带errno的那条结果词是多变的, 按前缀读.
func parseSocketConnectVerdict(out string) (socketConnectVerdict, int) {
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), socketConnectPrefix)
		if !ok {
			continue
		}
		switch rest {
		case socketConnectNoneWord:
			return connectNoVerdict, 0
		case socketConnectRefusedWord:
			return connectRefused, 0
		case socketConnectAbsentWord:
			return connectAbsent, 0
		case socketConnectHeldWord:
			return connectHeld, 0
		case socketConnectSpokeWord:
			return connectSpoke, 0
		case socketConnectClosedWord:
			return connectClosed, 0
		}
		if errno, err := strconv.Atoi(strings.TrimPrefix(rest, socketConnectOtherWord+"-")); err == nil {
			return connectOther, errno
		}
		// 词认不出 (含`other-`后不是数字, 如解释器吐出的`None`): 判不了, 但绝不算"没问成".
		return connectOther, 0
	}
	return connectNoVerdict, 0
}

// remoteSocketState: 检查在远端路径上看到什么, 又做了什么; 零值就是允许起会话的状态.
type remoteSocketState int

const (
	socketFree        remoteSocketState = iota // 路径上什么都没有
	socketReclaimed                            // 遗留socket已被删除
	socketLive                                 // 有东西在监听
	socketNotASocket                           // 挡路的是非socket文件
	socketStuck                                // 遗留socket还在, 删不掉
	socketUnjudgeable                          // 主机问不到, 或没有回答
	socketUnwritable                           // 有东西在, 本用户不可写
)

// String: 让失败信息读作`socketUnjudgeable`而不是`state 5`.
func (s remoteSocketState) String() string {
	switch s {
	case socketFree:
		return "socketFree"
	case socketReclaimed:
		return "socketReclaimed"
	case socketLive:
		return "socketLive"
	case socketNotASocket:
		return "socketNotASocket"
	case socketStuck:
		return "socketStuck"
	case socketUnjudgeable:
		return "socketUnjudgeable"
	case socketUnwritable:
		return "socketUnwritable"
	}
	return fmt.Sprintf("remoteSocketState(%d)", s)
}

// maySkipRemoteCheck: `--skip-remote-check`只覆盖"检查根本做不成或分不出";
// 路径自身给出的判定 (有监听者, 非socket, 删不掉的残留, 不可写) 不由该flag推翻.
func (s remoteSocketState) maySkipRemoteCheck() bool {
	return s == socketUnjudgeable
}

// probeRemoteSocketForm: 问远端remoteSocket处有什么; 只有错误为nil时状态才有意义.
func probeRemoteSocketForm(sshArgs []string, remoteSocket string, run SSHCommandRunner) (socketForm, error) {
	out, err := run(sshArgs, remoteSocketForm(remoteSocket))
	if err != nil {
		// 原样返回: 调用方用自己的措辞描述这个失败, 包一层只会重复.
		return formUnknown, err
	}
	return parseSocketForm(out), nil
}

// classifyRemoteSocketInUserDomain: 让远端用户域里的解释器去连remoteSocket, 读它的判定.
// runner的错误与没有结果词同义, 两者都让调用方退回sshd转发那条路, 详见`CheckRemoteSocketFree`.
func classifyRemoteSocketInUserDomain(sshArgs []string, remoteSocket string, run SSHCommandRunner) (socketConnectVerdict, int, error) {
	out, err := run(sshArgs, remoteSocketConnect(remoteSocket))
	if err != nil {
		return connectNoVerdict, 0, err
	}
	verdict, errno := parseSocketConnectVerdict(out)
	return verdict, errno, nil
}

// 会话与分类连接都要它: 两处的`-R` (与分类的`-L`) 不能被用户配置或参数清掉, 该项全有全无,
// 置yes会把它们一起丢掉; 置no只留下配置文件给该主机的转发,本就属于本次会话.
// 只有一次性查询连接用相反的`sshClearAllForwardings=yes` (详见`sshCommandArgs`).
const sshKeepForwardings = "ClearAllForwardings=no"

// 探测连接也强制它:任一转发立不起来 (本地端口被抢, 控制socket在远端绑不上) 就让ssh带自己的报错
// 退出而不是静默留着;半截的连接要么白等到超时,要么把别的进程的应答读成远端路径的结局.
const sshExitOnForwardFailure = "ExitOnForwardFailure=yes"

type socketForwardSpec struct {
	// sshd连到`controlPath`时发布的本地端口,承载正向控制
	controlPort int
	// 本检查自建自管的远端socket路径,控制只碰它,绝不是被测路径
	controlPath string
	// sshd连到`targetPath`时发布的本地端口,承载分类判定
	targetPort int
	targetPath string
	// 控制socket回连的本地端口:接受并保持连接才算完成控制
	holdPort int
}

// 分类连接的ssh参数: 沿用调用方的参数到达同一主机, 另加三个转发 (控制, 控制回连, 被测路径).
// 路径在`-L`/`-R`里会被ssh展开%记号, 故先转义 (详见`percentEscape`); `-N`因为本连接只有转发.
// 两个强制的转发选项详见`sshKeepForwardings`与`sshExitOnForwardFailure`.
func sshForwardArgs(sshArgs []string, spec socketForwardSpec) ([]string, error) {
	destination, connFlags, err := ParseSSHArgs(sshArgs)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(connFlags)+14)
	args = append(args, "-o", sshKeepForwardings, "-o", sshExitOnForwardFailure, "-N")
	args = append(args, connFlags...)
	args = append(args,
		"-R", percentEscape(spec.controlPath)+":127.0.0.1:"+strconv.Itoa(spec.holdPort),
		"-L", "127.0.0.1:"+strconv.Itoa(spec.controlPort)+":"+percentEscape(spec.controlPath),
		"-L", "127.0.0.1:"+strconv.Itoa(spec.targetPort)+":"+percentEscape(spec.targetPath),
	)
	args = append(args, destination)
	return args, nil
}

// 正向控制的socket名前缀:要短,因得挤在被测路径旁,后者本身可能已接近
// unix socket路径107字节的上限;又要有辨识度,免得被当成别人的socket.
const controlSocketPrefix = ".gpg-agent-forward-"

// 正向控制的socket与被测路径同目录: sshd要绑该路径, 该目录本就必须可写.
// 名字唯一且足够短, 免得越过unix socket路径上限; 放不下时判不了, 是拒绝而非截断.
func controlSocketPath(remoteSocket string) (string, error) {
	suffix, err := randomHex(6)
	if err != nil {
		return "", err
	}
	dir := path.Dir(remoteSocket)
	if dir == "" || dir == "." {
		dir = "/"
	}
	p := path.Join(dir, controlSocketPrefix+suffix)
	if p == remoteSocket {
		return "", fmt.Errorf("the control socket would be the path under test (%s)", p)
	}
	if err := ValidateRemoteSocket(p); err != nil {
		return "", fmt.Errorf("the control socket for %s: %w", remoteSocket, err)
	}
	return p, nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

type socketForwardVerdict int

const (
	// forwardUnjudgeable:控制未通过或连接没做成,此判定下什么都不能删
	forwardUnjudgeable socketForwardVerdict = iota
	// forwardLive:有东西应答并保持连接
	forwardLive
	// forwardDead:连接没答话就结束了
	forwardDead
)

type localConnKind int

const (
	// localUnclassifiable:连不上,ssh已退出,或读出了与远端路径无关的错误;由此得不出判定
	localUnclassifiable localConnKind = iota
	// localHeld:已连接,既无话语也不关闭
	localHeld
	// localClosed:已连接,对端结束且ssh还活着;同sshd那条路的"连接结束"
	localClosed
)

// String: 让失败信息读作`localUnclassifiable`而不是`0`.
func (k localConnKind) String() string {
	switch k {
	case localUnclassifiable:
		return "localUnclassifiable"
	case localHeld:
		return "localHeld"
	case localClosed:
		return "localClosed"
	}
	return fmt.Sprintf("localConnKind(%d)", k)
}

// 分类等待ssh发布本地端口的时限:覆盖ssh自身的连接,故给得宽;
// 预检发生在安装信号处理之前,答得慢的主机也要分类得出而非放弃.
const socketProbeDialTimeout = 6 * time.Second

// 连接保持沉默多久算被持有:无人监听的socket会立刻结束连接,所以这不是耐心,
// 而是答案可靠的那一半:沉默这么久仍开着的连接已被不说话的进程接受(gpg-agent即是).
// 留的疑问朝安全方向:慢到连不上都要这么久的远端读作live,检查即拒绝.
const socketProbeReadTimeout = 1200 * time.Millisecond

// 让远端主机自己连remoteSocket,据此报告那里有什么.
// 答案不可信者(控制未通过或连接没做成)一律返回`forwardUnjudgeable`:
// 无控制则无判定,详见`remoteSocketForm`.
func classifyRemoteSocket(sshArgs []string, remoteSocket, controlPath string) (socketForwardVerdict, error) {
	// 控制`-R`转发的本地端:sshd连上远端控制socket并把连接隧道到这里,
	// 接受并保持它才算走完控制所证明的那条链.
	hold, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return forwardUnjudgeable, err
	}
	defer hold.Close()
	// 控制链走通的第一手证据: 连接抵达本端的hold. 有了它, 控制腿不必等满读超时 (详见`acceptAndHold`).
	accepted := make(chan struct{}, 1)
	acceptAndHold(hold, accepted)

	controlPort, err := freeLoopbackPort()
	if err != nil {
		return forwardUnjudgeable, err
	}
	targetPort, err := freeLoopbackPort()
	if err != nil {
		return forwardUnjudgeable, err
	}

	args, err := sshForwardArgs(sshArgs, socketForwardSpec{
		controlPort: controlPort,
		controlPath: controlPath,
		targetPort:  targetPort,
		targetPath:  remoteSocket,
		holdPort:    hold.Addr().(*net.TCPAddr).Port,
	})
	if err != nil {
		return forwardUnjudgeable, err
	}

	cmd := exec.Command("ssh", args...)
	// 保留ssh关于被拒转发的输出:它指出该看哪一侧;用与查询连接相同的有界缓冲,话痨主机撑不大进程
	var stderr boundedBuffer
	cmd.Stderr = &stderr
	// 同`runSSHQueryContext`: 后代 (ProxyCommand, wrapper) 可能抓着stderr管道不放, 没有它Wait等不到头,
	// `exited`永不关闭, 下面两条腿都失去唯一的提前退出 (详见`sshWaitDelay`).
	cmd.WaitDelay = sshWaitDelay
	if err := cmd.Start(); err != nil {
		return forwardUnjudgeable, err
	}
	exited := make(chan struct{})
	go func() {
		_ = cmd.Wait()
		close(exited)
	}()
	// 每条路径上都杀ssh,成功路径也一样:那时连接已给出答案,不再需要它
	defer func() {
		_ = cmd.Process.Kill()
		select {
		case <-exited:
		case <-time.After(2 * time.Second):
		}
	}()

	if kind := classifyLocalPort(controlPort, exited, accepted); kind != localHeld {
		// 控制没走通:本地端口关闭或缺失说明不了远端路径什么,sshd拒绝stream-local连接
		// 与无人监听的socket长得一模一样;ssh有话时附在后面.
		detail := strings.TrimSpace(stderr.String())
		if detail != "" {
			detail = "; ssh said: " + lastLine(detail)
		}
		return forwardUnjudgeable, fmt.Errorf(
			"the control connection through %s was not established (%v)%s", controlPath, kind, detail)
	}
	switch classifyLocalPort(targetPort, exited, nil) {
	case localHeld:
		return forwardLive, nil
	case localClosed:
		return forwardDead, nil
	default:
		return forwardUnjudgeable, fmt.Errorf(
			"nothing answered on the local port %s was to be connected through; ssh said: %s",
			remoteSocket, lastLine(strings.TrimSpace(stderr.String())))
	}
}

// ssh把结束原因放在最后一行
func lastLine(s string) string {
	if s == "" {
		return "(nothing)"
	}
	lines := strings.Split(s, "\n")
	return lines[len(lines)-1]
}

// 端口是等来的而非假定: ssh在自身连接建立后才发布它; ssh已退出则提前结束等待.
// accepted非nil时是控制腿: 远端控制链走通会通报一次, 拿到它就不必等满`socketProbeReadTimeout`.
func classifyLocalPort(port int, exited, accepted <-chan struct{}) localConnKind {
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(socketProbeDialTimeout)
	var conn net.Conn
	for {
		c, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
		if err == nil {
			conn = c
			break
		}
		select {
		case <-exited:
			return localUnclassifiable
		default:
		}
		if !time.Now().Before(deadline) {
			return localUnclassifiable
		}
		time.Sleep(20 * time.Millisecond)
	}
	defer conn.Close()

	if err := conn.SetReadDeadline(time.Now().Add(socketProbeReadTimeout)); err != nil {
		return localUnclassifiable
	}
	if accepted == nil {
		return readLocalKind(conn, exited)
	}
	// 读要留着兜"链没走通"的一侧: 那条路以连接结束呈现; 通报先到就以它为准.
	outcome := make(chan localConnKind, 1)
	go func() { outcome <- readLocalKind(conn, exited) }()
	select {
	case <-accepted:
		return localHeld
	case kind := <-outcome:
		// 通报与结局同时到: 通报是更强的一手证据.
		select {
		case <-accepted:
			return localHeld
		default:
		}
		return kind
	}
}

// readLocalKind: 连接读到的结局. 字节是独立答案: 对面有东西可对话, 即为活路径; 读以超时告终是
// "被持有" (不说话的监听者就是这样). 只有"对端结束且ssh还活着"才算`localClosed`: 连接被重置,
// 或读到结束/超时而ssh已经退出, 说明结局来自本地这一侧, 与远端路径无关 (详见`classifyLocalPort`).
func readLocalKind(conn net.Conn, exited <-chan struct{}) localConnKind {
	buf := make([]byte, 64)
	n, err := conn.Read(buf)
	if n > 0 {
		return localHeld
	}
	alive := true
	select {
	case <-exited:
		alive = false
	default:
	}
	switch {
	case err == nil || errors.Is(err, io.EOF):
		// 对端结束 (干净EOF, `net.Conn`把它报作`io.EOF`); ssh死了则这结局来自本地.
		if !alive {
			return localUnclassifiable
		}
		return localClosed
	case isTimeout(err):
		if !alive {
			return localUnclassifiable
		}
		return localHeld
	}
	return localUnclassifiable
}

// isTimeout: 读错误是不是超时.
func isTimeout(err error) bool {
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// 接受l上的连接并一直保持,直到l关闭;这是控制`-R`转发的本地落点:连接保持即证据.
// 第一个被接受时向accepted通报一次, 控制腿据此立刻得出结论.
func acceptAndHold(l net.Listener, accepted chan<- struct{}) {
	go func() {
		var held []net.Conn
		defer func() {
			for _, c := range held {
				c.Close()
			}
		}()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			select {
			case accepted <- struct{}{}:
			default:
			}
			held = append(held, c)
		}
	}()
}

// 返回一个无人监听的loopback端口; 返回前已关闭, 存在被别人抢走的窗口.
// 不能用`ssh -L`的0端口绕开 (ssh拒绝零本地端口); 窗口代价有界: 绑不上时探测连接带错退出.
func freeLoopbackPort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := l.Addr().(*net.TCPAddr).Port
	if err := l.Close(); err != nil {
		return 0, err
	}
	return port, nil
}

// 预检用的两个分类函数;做成变量便于测试替换判定,无需假ssh即可覆盖调用方各分支;
// 连接本身在`remote_probe_test.go`里用真绑定真连接的假ssh端到端覆盖.
var (
	classifyRemoteSocketUserDomain = classifyRemoteSocketInUserDomain
	classifyRemoteSocketForward    = classifyRemoteSocket
)

// hasMarkerLine: 输出里有没有某条独立成行的标记; 判定取的永远是整行, 不是扫子串.
func hasMarkerLine(out, marker string) bool {
	for _, line := range strings.Split(out, "\n") {
		if strings.TrimSpace(line) == marker {
			return true
		}
	}
	return false
}

// 删除远端remoteSocket并报告是否已消失;两种结果都没报算删除失败,不算成功
func removeRemoteSocket(sshArgs []string, remoteSocket string, run SSHCommandRunner) (bool, error) {
	out, err := run(sshArgs, remoteSocketRemove(remoteSocket))
	if err != nil {
		return false, err
	}
	return hasMarkerLine(out, socketReclaimedMarker), nil
}

const (
	startAnywayHint = "\n  Pass --skip-remote-check to start the session anyway, or --remote-socket PATH to use a different path."
	otherPathHint   = "\n  Pass --remote-socket PATH to use a different path."
)

// 让sshd即将绑定的远端路径可用,不可用则说明原因.
// 该路径是gpg找agent的地方: 活socket不能覆盖, 无人监听的遗留经确认无人应答后才删.
// 确认先问远端用户域的连接 (见`remoteSocketConnect`), 没有解释器时才退回sshd自己连
// (见`checkRemoteSocketByForward`, 它不删除); 删除只在"连接被拒"且同一趟里重验后发生
// (见`remoteSocketReclaim`). 仅error为nil才放行, `--skip-remote-check`的规则见`maySkipRemoteCheck`.
func CheckRemoteSocketFree(sshArgs []string, remoteSocket string, run SSHCommandRunner) (remoteSocketState, error) {
	form, err := probeRemoteSocketForm(sshArgs, remoteSocket, run)
	if err != nil {
		return socketUnjudgeable, fmt.Errorf("could not check what is at %s on the remote host: %w", remoteSocket, err)
	}
	switch form {
	case formAbsent:
		return socketFree, nil
	case formUnwritable:
		return socketUnwritable, fmt.Errorf(
			"%s on the remote host is not writable by your user there, so a connect cannot tell a listener from a refused one.\n"+
				"  Nothing was removed. Do not delete it yourself: something may be listening. Check it with ls -l %s."+
				otherPathHint,
			remoteSocket, shellQuoteSingle(remoteSocket))
	case formNotASocket:
		return socketNotASocket, fmt.Errorf(
			"%s exists on the remote host and is not a socket, so it is not a leftover agent socket.\n"+
				"  Nothing was removed. Move it out of the way, or pass --remote-socket PATH to use a different path.",
			remoteSocket)
	case formUnknown:
		return socketUnjudgeable, fmt.Errorf(
			"could not check what is at %s on the remote host: the host did not answer\n"+
				"  (no usable sh, a login shell that rejects the command, or filtered output).\n"+
				"  Starting unchecked may let sshd bind over a live agent socket."+
				startAnywayHint,
			remoteSocket)
	}

	// 分类先问远端用户域: 连接者是远端gpg自己所在的域, 拿到的errno就是判决, 不需要阳性对照,
	// 也不要求sshd能连上自己绑的socket; 详见`remoteSocketConnect`.
	verdict, errno, _ := classifyRemoteSocketUserDomain(sshArgs, remoteSocket, run)
	switch verdict {
	case connectAbsent:
		return socketFree, nil
	case connectRefused:
		return reclaimRemoteSocket(sshArgs, remoteSocket, run)
	case connectClosed:
		// 能连上就是有东西接受过连接; 那个东西可能就是正在关闭或重载的agent, 删了socket文件
		// 它就丢了自己的路径. 与"有监听者"同样停下.
		return socketLive, closedSocketError(remoteSocket)
	case connectHeld, connectSpoke:
		return socketLive, liveSocketError(remoteSocket)
	case connectOther:
		return socketUnjudgeable, fmt.Errorf(
			"your user on the remote host could not connect to %s (errno %d), so whether anything is listening is unknown\n"+
				"  (SELinux may deny the connect, or the path may have changed). Nothing was removed; check it with ls -l %s."+
				startAnywayHint,
			remoteSocket, errno, shellQuoteSingle(remoteSocket))
	}
	// connectNoVerdict: 远端没有解释器能回报, 或它什么都没打出来; 退回sshd转发那条路.
	return checkRemoteSocketByForward(sshArgs, remoteSocket, run)
}

// checkRemoteSocketByForward: 退回路径: 让远端sshd经stream-local转发自己连那个路径, 用正向
// 控制证明这类连接本身是允许的. 它从不删除: "连接结束"分不开"没人监听"与"域策略拒绝的connect";
// 控制socket与被测路径同目录, 存在SELinux一类加固时sshd连不了它, 于是这条路判不出来.
func checkRemoteSocketByForward(sshArgs []string, remoteSocket string, run SSHCommandRunner) (remoteSocketState, error) {
	control, err := controlSocketPath(remoteSocket)
	if err != nil {
		return socketUnjudgeable, fmt.Errorf("could not tell whether %s on the remote host is in use: %w", remoteSocket, err)
	}
	verdict, err := classifyRemoteSocketForward(sshArgs, remoteSocket, control)
	// 控制socket是本检查在远端的自有临时资源,无论分类结论如何都删;删除失败不报:
	// 留下的只是无人监听的socket,正是下次预检会回收的东西.
	removeRemoteSocketBestEffort(sshArgs, control, run)
	if err != nil {
		return socketUnjudgeable, fmt.Errorf(
			"could not tell whether %s on the remote host is in use: no interpreter reported on it, and the sshd fallback failed: %v.\n"+
				"  The fallback needs stream-local forwarding both ways; an sshd that restricts it, or its own SELinux policy\n"+
				"  forbidding connections to sockets it bound, fails the same way. Nothing was removed."+
				startAnywayHint,
			remoteSocket, err)
	}
	switch verdict {
	case forwardLive:
		return socketLive, liveSocketError(remoteSocket)
	case forwardDead:
		// 这条路判不了"没人监听": 域策略拒绝的connect与没人监听同样以连接结束呈现, 对照在手也分不开.
		return socketUnjudgeable, fmt.Errorf(
			"could not tell whether %s on the remote host is in use: the fallback check saw the connection end,\n"+
				"  where nothing listening and a connect the sshd's own domain may not make look the same. Nothing was removed."+
				startAnywayHint,
			remoteSocket)
	default: // forwardUnjudgeable:没有得到关于该路径的判定
		return socketUnjudgeable, fmt.Errorf(
			"could not tell whether %s on the remote host is in use: the check could not make its connection.\n"+
				"  Nothing was removed."+
				startAnywayHint,
			remoteSocket)
	}
}

// reclaimRemoteSocket: 删掉判定为遗留的socket; 删不掉就不放行, 路径上还挡着东西.
// 删除命令自带一次重新分类 (详见`remoteSocketReclaim`), 第一趟判定与删除之间的窗口由它兜住.
func reclaimRemoteSocket(sshArgs []string, remoteSocket string, run SSHCommandRunner) (remoteSocketState, error) {
	out, err := run(sshArgs, remoteSocketReclaim(remoteSocket))
	if err != nil {
		return socketUnjudgeable, fmt.Errorf(
			"a socket nothing was listening on is left at %s on the remote host, and re-checking it before removal failed: %v.\n"+
				"  Nothing was removed."+startAnywayHint,
			remoteSocket, err)
	}
	verdict, _ := parseSocketConnectVerdict(out)
	switch verdict {
	case connectAbsent:
		// 两次分类之间路径没了: 健康, 没有要删的东西.
		return socketFree, nil
	case connectRefused:
		if hasMarkerLine(out, socketReclaimedMarker) {
			return socketReclaimed, nil
		}
		if hasMarkerLine(out, socketStuckMarker) {
			return socketStuck, fmt.Errorf(
				"a socket nothing is listening on is left at %s on the remote host, and it could not be removed."+
					otherPathHint,
				remoteSocket)
		}
		// 重验是拒绝, 但删除没给出结果行: 命令没跑完, 删没删成无从知道.
		return socketUnjudgeable, fmt.Errorf(
			"a socket nothing was listening on is left at %s on the remote host, and whether removing it succeeded is unknown."+
				startAnywayHint,
			remoteSocket)
	case connectHeld, connectSpoke, connectClosed:
		return socketLive, fmt.Errorf(
			"%s on the remote host was not in use a moment ago, but something bound it before it could be removed;\n"+
				"  nothing was removed. Run the check again, or pass --remote-socket PATH to use a different path.",
			remoteSocket)
	default: // connectOther, connectNoVerdict: 重验没答上来 (解释器不见了, 或回答读不懂)
		return socketUnjudgeable, fmt.Errorf(
			"a socket nothing was listening on is left at %s on the remote host, and the re-check before removal\n"+
				"  could not be made (no interpreter answered, or its answer could not be read); nothing was removed."+
				startAnywayHint,
			remoteSocket)
	}
}

// closedSocketError: 连接被接受后又立刻结束时不放行的说明.
func closedSocketError(remoteSocket string) error {
	return fmt.Errorf(
		"something at %s on the remote host accepted the connection and then ended it without a word;\n"+
			"  likely that host's own gpg-agent stopping, reloading, or at its connection limit. Nothing was removed.\n"+
			"  Stop that agent (gpgconf --kill gpg-agent) and retry, or pass --remote-socket PATH.",
		remoteSocket)
}

// liveSocketError: 路径上有监听者时不放行的说明; 两条分类路都给出同一个判定.
func liveSocketError(remoteSocket string) error {
	return fmt.Errorf(
		"%s already exists on the remote host, in use by that host's own gpg-agent.\n"+
			"  Forwarding onto it would make gpg talk to the remote agent instead of the Windows one.\n"+
			"  Stop the remote agent first:\n"+
			"      gpgconf --kill gpg-agent\n"+
			"      echo no-autostart >> ~/.gnupg/gpg.conf\n"+
			"  (remove the leftover socket if it survives: rm -f -- %s)\n"+
			"  Pass --remote-socket PATH to use a different path instead.",
		remoteSocket, shellQuoteSingle(remoteSocket))
}

// 删除path并丢弃判定与失败;用于控制socket,它是本检查自己的资源,不是判定的对象:
// 删除失败留下的只是无人监听的socket,正是下次预检会回收的.
func removeRemoteSocketBestEffort(sshArgs []string, path string, run SSHCommandRunner) {
	_, _ = removeRemoteSocket(sshArgs, path, run)
}

// `sshWaitDelay`: ssh消失后Wait最多再等多久它的输出管道. 后代 (ProxyCommand, wrapper,
// sshd fork的守护进程) 持有继承的stdout, 不设它等待就杀不掉.
const sshWaitDelay = 200 * time.Millisecond

// `sshQueryTimeout`: 一次性查询的时限, 含ssh自己的连接与每个探针. 远端只跑shell内建命令,
// 20秒留给负载高的主机; 预检跑在信号处理安装之前, 不返回的查询无法被中断.
const sshQueryTimeout = 20 * time.Second

// 构造一次性查询的ssh参数:丢掉会阻止远端命令运行的选项,并清掉会改变主机面貌的转发.
// `ClearAllForwardings`放最前:取舍详见`sshClearAllForwardings`,首值详见`sshOptionDroppedForQuery`.
func sshCommandArgs(sshArgs []string, remoteCommand string) ([]string, error) {
	destination, connFlags, err := ParseSSHArgs(sshArgs)
	if err != nil {
		return nil, err
	}
	args := make([]string, 0, len(connFlags)+4)
	args = append(args, "-o", sshClearAllForwardings)
	args = append(args, connFlags...)
	args = append(args, destination, remoteCommand)
	return args, nil
}

// remoteCommand的runner,超时同`runSSHQuery`的`sshQueryTimeout`:`run.go`的ssh子命令把它交给
// `CheckRemoteSocketFree`作探针的runner,不返回的探针不能挂住整个调用;不限时用`runSSHQueryContext`.
func runSSHCommand(sshArgs []string, remoteCommand string) (string, error) {
	args, err := sshCommandArgs(sshArgs, remoteCommand)
	if err != nil {
		return "", err
	}
	return runSSHQuery(args)
}

func runSSHQuery(args []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sshQueryTimeout)
	defer cancel()
	return runSSHQueryContext(ctx, args)
}

// 一次性远端命令只有这里启动ssh, 超时与等待延迟都在这一处施加.
// WaitDelay截断的等待不是失败的查询: 已收集的输出就是ssh的回答; 无判定行由调用方拒绝.
// 两个流都走有界缓冲, 话痨主机撑不大本进程; 缓冲留尾部, 而答案恰在尾部.
func runSSHQueryContext(ctx context.Context, args []string) (string, error) {
	cmd := exec.CommandContext(ctx, "ssh", args...)
	cmd.WaitDelay = sshWaitDelay
	var stdout, stderr boundedBuffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		// 超时的截止时间先以信号到达这里:Wait优先报被杀进程的退出状态而非ctx的错误,
		// 死于信号的进程没有退出码(-1);"signal: killed"本身不说明原因,故并列ctx错误;
		// 保持包装,调用方能分辨这是超时而非ssh自己的判定.
		var exitErr *exec.ExitError
		if ctxErr := ctx.Err(); ctxErr != nil && errors.As(err, &exitErr) && exitErr.ExitCode() == -1 {
			err = fmt.Errorf("%w: %w", err, ctxErr)
		}
		msg := strings.TrimSpace(stderr.String())
		if msg != "" {
			return "", fmt.Errorf("%w: %s", err, msg)
		}
		return "", err
	}
	return stdout.String(), nil
}
