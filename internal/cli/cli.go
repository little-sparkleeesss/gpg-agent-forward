package cli

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// `DefaultRelayPort`是relay监听的loopback端口: 数字取好记的, 被占用时用`--port`改.
const DefaultRelayPort = 29173

// 用参数向量而不是shell字符串: 保住用户参数, 无引号与注入之虞.
// `-R`的路径经ssh的token展开, 路径里的`%`要翻倍转义, 否则监听的是展开结果而非探针查过的路径.
// 用户没配`ExitOnForwardFailure`时补上: 缺了它失败静默, 签名会悄悄改用远端agent.
// `ClearAllForwardings=no`排最前: 该项连命令行上的`-R`一起清, 标量选项取先读到的值
// (详见`sshKeepForwardings`).
func BuildSSHArgs(userArgs []string, remoteSocket string, port int) []string {
	spec := fmt.Sprintf("%s:127.0.0.1:%d", percentEscape(remoteSocket), port)
	args := make([]string, 0, len(userArgs)+6)
	args = append(args, "-o", sshKeepForwardings)
	args = append(args, "-R", spec)
	if !userSetForwardFailure(userArgs) {
		args = append(args, "-o", sshExitOnForwardFailure)
	}
	args = append(args, userArgs...)
	return args
}

// ssh的token展开里字面百分号写作两个; 进`-L`/`-R`参数的路径都要转义, ssh在那里也展开.
func percentEscape(s string) string {
	return strings.ReplaceAll(s, "%", "%%")
}

// `ExitOnForwardFailure`在`-o`关键字里的拼写, 小写; 关键字一律按这种拼写比较, 详见`sshOptionKey`.
const exitOnForwardFailureKey = "exitonforwardfailure"

// 用户已显式设置它时沿用它, 不追加; 只看`-o`真设的选项: 目的主机, `ProxyCommand`的值,
// 远端命令里的字样都不是它, ssh自己也不把这些地方读作选项.
func userSetForwardFailure(userArgs []string) bool {
	_, _, optionKeys := scanSSHUserArgs(userArgs)
	for _, key := range optionKeys {
		if key == exitOnForwardFailureKey {
			return true
		}
	}
	return false
}

// ssh子命令认这些选项, 其余选项形状的参数都归ssh. `--idle`的值虽被忽略也必须在这里
// 消费掉: ssh没有这个选项, 透传过去会拒绝启动会话, 详见`runSSH`.
var sshOwnFlags = map[string]bool{
	"-socket-file":    true,
	"--socket-file":   true,
	"-port":           true,
	"--port":          true,
	"-idle":           true,
	"--idle":          true,
	"-remote-socket":  true,
	"--remote-socket": true,
}

// 开关选项单列: `sshOwnFlags`会把后一个参数当值消费, 混进去会吞掉目标主机.
var sshOwnBoolFlags = map[string]bool{
	"-skip-remote-check":  true,
	"--skip-remote-check": true,
}

// ssh自带`-N`, `-p`, `-i`, `-o`, 交给通用flag解析器会被拒; 这里只消费自己认识的选项,
// 其余原样透传并保持顺序; `--`结束gpg-agent-forward的解析.
// 消费只在ssh眼里的选项区里进行, 边界详见`scanSSHUserArgs`: 目的地之后ssh仍会重排选项,
// 但远端命令起点之后的一切都是远端命令的参数, 在那里消费会剥掉用户命令自己的参数.
func SplitSSHArgs(args []string) (own, through []string) {
	own, through, _ = scanSSHUserArgs(args)
	return own, through
}

// scanSSHUserArgs: 按ssh自己的语法扫一遍`ssh`子命令的参数, 分成own与through, 并取回
// 选项区里每个`-o`设置的关键字 (小写, 用`sshOptionKey`读).
// 选项区一直延伸到远端命令起点: 第一个非选项参数是目标主机, 之后ssh仍会重排选项
// (`ssh host -p 2222`合法), 那里的gaf选项照旧归own; 但目的地之后第一个非选项参数起
// 就是远端命令, 其后的一切原样进through, 长得像选项也不再解析: ssh自己也不会把它当选项.
func scanSSHUserArgs(args []string) (own, through, optionKeys []string) {
	haveDest := false
	for i := 0; i < len(args); {
		a := args[i]
		if a == "--" {
			through = append(through, args[i+1:]...)
			return own, through, optionKeys
		}
		name := a
		hasValue := false
		if eq := indexByte(a, '='); eq >= 0 {
			name, hasValue = a[:eq], true
		}
		if sshOwnFlags[name] {
			own = append(own, a)
			if !hasValue && i+1 < len(args) {
				i++
				own = append(own, args[i])
			}
			i++
			continue
		}
		if sshOwnBoolFlags[name] {
			own = append(own, a)
			i++
			continue
		}
		// ssh眼里的非选项 (空串与`-`同, 详见`ParseSSHArgs`): 第一个是目标主机, 目的地之后
		// 的下一个就是远端命令起点, 它和它后面的一切都只原样交给ssh.
		if a == "" || a == "-" || a[0] != '-' {
			if haveDest {
				through = append(through, args[i:]...)
				return own, through, optionKeys
			}
			haveDest = true
			through = append(through, a)
			i++
			continue
		}
		// 值型选项连它的取值一起交出去: 漏掉取值, 那个值会被当成目标主机或命令起点.
		span, key := sshOptionSpan(args, i)
		if key != "" {
			optionKeys = append(optionKeys, key)
		}
		through = append(through, args[i:i+span]...)
		i += span
	}
	return own, through, optionKeys
}

// sshOptionSpan: args[i] (以`-`开头) 按ssh的读法是一个选项时, 返回它连同取值占的参数个数
// (附着形1个, 分离形2个; 不会越过向量末尾) 和它用`-o`设置的关键字 (小写); 取值字母与簇写
// 读法同`ParseSSHArgs`, 选项表是`sshFlagTakesValue`.
// 取值要整个跳过: 漏掉它, 那个值会被当成目标主机或远端命令起点, 后面的gaf选项就不再被消费.
// `--option`是`-o`的GNU式拼写 (ssh自己会拒掉它); 它的值同样跳过, 免得被读成目标主机,
// 但它不算设置了关键字, 那个拼写到不了ssh.
func sshOptionSpan(args []string, i int) (span int, optionKey string) {
	a := args[i]
	if a == "--option" || strings.HasPrefix(a, "--option=") {
		if a == "--option" && i+1 < len(args) {
			return 2, ""
		}
		return 1, ""
	}
	group := a[1:]
	for j := 0; j < len(group); j++ {
		c := group[j]
		if !sshFlagTakesValue[c] {
			continue
		}
		value := group[j+1:]
		span = 1
		if value == "" && i+1 < len(args) {
			value, span = args[i+1], 2
		}
		if c == 'o' {
			optionKey = sshOptionKey(value)
		}
		return span, optionKey
	}
	return 1, ""
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

// Windows上gpg-agent extra socket文件的路径; libassuan把模拟socket放在`%LOCALAPPDATA%\gnupg`,
// 与通常放密钥的GnuPG homedir(`%APPDATA%\gnupg`)不是同一个目录.
func DefaultSocketFile(localAppData, homedir string) string {
	if localAppData == "" {
		return filepath.Join(homedir, "S.gpg-agent.extra")
	}
	return filepath.Join(localAppData, "gnupg", "S.gpg-agent.extra")
}

func ValidatePort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d out of range 1-65535", port)
	}
	return nil
}

// 拒绝ssh会读错的远端socket路径, 也拒绝过不了远端登录shell的路径: 冒号会在路径经过的
// `-L`/`-R`里被解析成地址分隔符, 超长则越过两端都强制的`sun_path`上限(含终止符108
// 字节, 可用107). 控制字符同理: `remoteSocketForm`的单行远端命令遇换行会散成多行,
// `csh`/`tcsh`拒绝跨行的引号词而什么都不跑, 调用方只能读成问不到主机; 其余C0控制符
// 与DEL一并拒绝, 详见`remoteSocketForm`; 空格和单引号合法, 本检查先于任何命令构造;
// 百分号同理, 由`percentEscape`转义而不是在这里拒绝.
func ValidateRemoteSocket(p string) error {
	if p == "" {
		return fmt.Errorf("remote socket path is empty")
	}
	for _, r := range p {
		if r == ':' {
			return fmt.Errorf("remote socket path %q must not contain ':'", p)
		}
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("remote socket path %q must not contain the control character %q (U+%04X): the remote command that reports what is at the path is a single-line command, so a path like this makes it run as several lines (csh and tcsh reject that)", p, r, r)
		}
	}
	if len(p) >= 108 {
		return fmt.Errorf("remote socket path is %d bytes, limit is 107", len(p))
	}
	return nil
}

func ParsePort(s string) (int, error) {
	p, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	if err := ValidatePort(p); err != nil {
		return 0, err
	}
	return p, nil
}
