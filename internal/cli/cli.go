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
	scan := scanSSHUserArgs(userArgs)
	for _, key := range scan.optionKeys {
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
	"-ephemeral":          true,
	"--ephemeral":         true,
}

// ssh自带`-N`, `-p`, `-i`, `-o`, 交给通用flag解析器会被拒; 这里只消费自己的选项, 其余原样透传.
// 消费边界详见`scanSSHUserArgs`.
func SplitSSHArgs(args []string) (own, through []string) {
	scan := scanSSHUserArgs(args)
	return scan.own, scan.through
}

// sshArgScan: 一遍扫描的结果. `commandStart`是远端命令在args里的起点, 没有时为len(args);
// `letters`是选项区里出现过的单字母选项, 供调用方判断模式.
type sshArgScan struct {
	own          []string
	through      []string
	optionKeys   []string
	letters      map[byte]bool
	commandStart int
	doubleDash   bool
	haveDest     bool
}

// scanSSHUserArgs: 按ssh自己的语法扫一遍`ssh`子命令的参数, 分成own与through, 并取回
// 选项区里每个`-o`设置的关键字 (小写) 与出现过的选项字母.
// 选项区到远端命令起点为止: 第一个非选项参数是目标主机 (`ssh host -p 2222`合法),
// 下一个非选项参数起就是远端命令, 其后的一切原样进through.
func scanSSHUserArgs(args []string) sshArgScan {
	scan := sshArgScan{commandStart: len(args), letters: make(map[byte]bool)}
	for i := 0; i < len(args); {
		a := args[i]
		if a == "--" {
			scan.doubleDash = true
			scan.through = append(scan.through, args[i+1:]...)
			return scan
		}
		name := a
		hasValue := false
		if eq := indexByte(a, '='); eq >= 0 {
			name, hasValue = a[:eq], true
		}
		if sshOwnFlags[name] {
			scan.own = append(scan.own, a)
			if !hasValue && i+1 < len(args) {
				i++
				scan.own = append(scan.own, args[i])
			}
			i++
			continue
		}
		if sshOwnBoolFlags[name] {
			scan.own = append(scan.own, a)
			i++
			continue
		}
		// ssh眼里的非选项 (空串与`-`同, 详见`ParseSSHArgs`): 第一个是目标主机,
		// 之后再出现非选项就是远端命令起点.
		if a == "" || a == "-" || a[0] != '-' {
			if scan.haveDest {
				scan.commandStart = i
				scan.through = append(scan.through, args[i:]...)
				return scan
			}
			scan.haveDest = true
			scan.through = append(scan.through, a)
			i++
			continue
		}
		// 长拼写不是单字母簇; `--option`的取值由`sshOptionSpan`跳过.
		if !strings.HasPrefix(a, "--") {
			for j := 0; j < len(a)-1; j++ {
				c := a[1+j]
				scan.letters[c] = true
				if sshFlagTakesValue[c] {
					break
				}
			}
		}
		// 值型选项连它的取值一起交出去: 漏掉取值, 那个值会被当成目标主机或命令起点.
		span, key := sshOptionSpan(args, i)
		if key != "" {
			scan.optionKeys = append(scan.optionKeys, key)
		}
		scan.through = append(scan.through, args[i:i+span]...)
		i += span
	}
	return scan
}

// sshOptionSpan: 按ssh的读法返回args[i]连同取值占的参数个数 (附着形1, 分离形2; 不越过末尾),
// 以及它用`-o`设置的关键字 (小写). 取值要整个跳过, 否则会被当成目标主机或命令起点;
// `--option`是ssh不认的GNU拼写, 同样跳过, 但不算设置了关键字.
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

// 拒绝ssh会读错的远端socket路径: 冒号会被`-L`/`-R`当成地址分隔符, 超过107字节越过`sun_path`.
// 控制字符会让单行远端命令散成多行 (csh/tcsh拒绝跨行引号词); 空格与单引号合法,
// `%`由`percentEscape`转义.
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
