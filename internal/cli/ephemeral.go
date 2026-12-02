package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
)

const (
	ephemeralSocketMarker = "gpg-agent-forward-ephemeral-socket="
	ephemeralHomeMarker   = "gpg-agent-forward-ephemeral-home="

	// sharedSocketHint: 会话隔离模式无法继续时唯一的出路.
	sharedSocketHint = "pass --ephemeral=false or --remote-socket PATH"
	// ephemeralCleanupFunc: 正常退出与兜底清理共用的清理体, h/s/d由`ephemeralDecodeLines`给出.
	ephemeralCleanupFunc = `cleanup() { rm -f -- "$h" "$s" 2>/dev/null; rmdir "$d" 2>/dev/null; };`
)

// remoteEphemeralSetup: 在远端建会话专属的GNUPGHOME符号链接, 算出gpg会用的agent socket
// 路径, 建好父目录并确认路径为空; 成功后用两行标记报告两个路径.
func remoteEphemeralSetup(suffix string) string {
	lines := []string{
		remoteOctalGuard(`echo 'gpg-agent-forward: the remote shell cannot decode octal escapes' >&2; exit 1`),
		`command -v gpgconf >/dev/null 2>&1 || { echo 'gpg-agent-forward: gpgconf is not on PATH on the remote host' >&2; exit 1; };`,
		`h=$(gpgconf --list-dirs homedir 2>/dev/null) || { echo 'gpg-agent-forward: gpgconf could not report the remote gpg home' >&2; exit 1; };`,
		`real=$(gpgconf --list-dirs agent-socket 2>/dev/null) || { echo 'gpg-agent-forward: gpgconf could not report the remote agent socket' >&2; exit 1; };`,
		`if [ -z "$h" ] || [ -z "$real" ]; then echo 'gpg-agent-forward: gpgconf reported an empty path' >&2; exit 1; fi;`,
		`case "$h" in /*) ;; *) echo 'gpg-agent-forward: gpgconf reported a relative gpg home' >&2; exit 1;; esac;`,
		`case "$real" in /*) ;; *) echo 'gpg-agent-forward: gpgconf reported a relative agent socket' >&2; exit 1;; esac;`,
		`realdir=${real%/*}; d=${XDG_RUNTIME_DIR:-}; case "$d" in /*) ;; *) d=;; esac;`,
		`if [ -z "$d" ] || [ ! -d "$d" ] || [ ! -w "$d" ]; then d=$realdir; fi;`,
		`p=$d/gaf-` + suffix + `;`,
		`if [ -e "$p" ] || [ -L "$p" ]; then echo 'gpg-agent-forward: a session home path already exists' >&2; exit 1; fi;`,
		`ln -s "$h" "$p" || { echo 'gpg-agent-forward: could not link the session gpg home' >&2; exit 1; };`,
		`s=$(GNUPGHOME="$p" gpgconf --list-dirs agent-socket 2>/dev/null) || { rm -f -- "$p"; echo 'gpg-agent-forward: gpgconf could not report the session agent socket' >&2; exit 1; };`,
		`if [ -z "$s" ] || [ "$s" = "$real" ]; then rm -f -- "$p"; echo 'gpg-agent-forward: the session agent socket would collide with the host agent socket' >&2; exit 1; fi;`,
		`case "$s" in "$h"|"$h"/*|"$p"|"$p"/*) rm -f -- "$p"; echo 'gpg-agent-forward: the session agent socket would live inside the real gpg home' >&2; exit 1;; esac;`,
		`dir=${s%/*}; hreal=$(cd "$h" 2>/dev/null && pwd -P) || hreal=$h; dreal=$(cd "$dir" 2>/dev/null && pwd -P) || dreal=$dir;`,
		`case "$dreal" in "$hreal"|"$hreal"/*) rm -f -- "$p"; echo 'gpg-agent-forward: the session agent socket would live inside the real gpg home' >&2; exit 1;; esac;`,
		`[ -d "$dir" ] || mkdir -m 700 -p "$dir" || { rm -f -- "$p"; echo 'gpg-agent-forward: could not create the session socket directory' >&2; exit 1; };`,
		`if [ -e "$s" ] || [ -L "$s" ]; then rm -f -- "$p"; echo 'gpg-agent-forward: the session agent socket already exists' >&2; exit 1; fi;`,
		`printf '%s%s\n' '` + ephemeralSocketMarker + `' "$s";`,
		`printf '%s%s\n' '` + ephemeralHomeMarker + `' "$p";`,
	}
	return remoteShCommand(lines...)
}

// parseEphemeralSetup: 读安装命令的标记行; 缺任何一行都不猜, 由调用方拒绝.
// 只去掉行尾的CR: 路径本身可以含空格.
func parseEphemeralSetup(out string) (socket, home string, err error) {
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSuffix(line, "\r")
		if rest, ok := strings.CutPrefix(line, ephemeralSocketMarker); ok {
			socket = rest
		} else if rest, ok := strings.CutPrefix(line, ephemeralHomeMarker); ok {
			home = rest
		}
	}
	if socket == "" || home == "" {
		return "", "", fmt.Errorf("the remote host did not report a session agent socket (output %q)", out)
	}
	return socket, home, nil
}

// validateEphemeralHome: 符号链接路径要进单行远端脚本, 所以不能带控制字符或换行.
func validateEphemeralHome(p string) error {
	if !strings.HasPrefix(p, "/") {
		return fmt.Errorf("session gpg home %q is not an absolute path", p)
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("session gpg home %q contains the control character %q (U+%04X)", p, r, r)
		}
	}
	return nil
}

// discoverEphemeralSocket: 让远端建好会话专属的homedir与socket路径, 返回两者.
func discoverEphemeralSocket(sshArgs []string, run SSHCommandRunner) (socket, home string, err error) {
	suffix, err := randomHex(8)
	if err != nil {
		return "", "", err
	}
	out, err := run(sshArgs, remoteEphemeralSetup(suffix))
	if err != nil {
		return "", "", fmt.Errorf("preparing a session-only gpg home on the remote host: %w", err)
	}
	socket, home, err = parseEphemeralSetup(out)
	if err != nil {
		cleanupEphemeralSocket(sshArgs, socket, home, run)
		return "", "", err
	}
	if err := ValidateRemoteSocket(socket); err != nil {
		cleanupEphemeralSocket(sshArgs, socket, home, run)
		return "", "", err
	}
	if !strings.HasPrefix(socket, "/") {
		cleanupEphemeralSocket(sshArgs, socket, home, run)
		return "", "", fmt.Errorf("session agent socket %q is not an absolute path", socket)
	}
	if err := validateEphemeralHome(home); err != nil {
		cleanupEphemeralSocket(sshArgs, socket, home, run)
		return "", "", err
	}
	return socket, home, nil
}

// ephemeralDecodeLines: 把会话home, socket与socket目录解码到$h/$s/$d.
// 路径走八进制, 外层登录shell可能是csh, 详见`octalEscapes`.
func ephemeralDecodeLines(home, socket string) []string {
	return []string{
		"h=" + remoteDecodePath(home) + ";",
		"s=" + remoteDecodePath(socket) + ";",
		"d=" + remoteDecodePath(path.Dir(socket)) + ";",
	}
}

// remoteEphemeralCleanup: 安装成功后会话没能起来时的兜底清理; 正常退出由会话脚本自己删.
func remoteEphemeralCleanup(socket, home string) string {
	lines := []string{remoteOctalGuard("exit 0")}
	lines = append(lines, ephemeralDecodeLines(home, socket)...)
	lines = append(lines, ephemeralCleanupFunc, "cleanup;", "exit 0")
	return remoteShCommand(lines...)
}

// cleanupEphemeralSocket: 兜底清理, 失败也不影响用户看到的错误; runtime目录里的残留
// 是随机的, 不会挡住下一次会话.
func cleanupEphemeralSocket(sshArgs []string, socket, home string, run SSHCommandRunner) {
	_, _ = run(sshArgs, remoteEphemeralCleanup(socket, home))
}

// ephemeralSessionScript: 远端sh脚本, 设置GNUPGHOME后运行用户shell, 退出时删掉本会话
// 的链接与socket. 不exec用户shell: 清理要在这个父进程里做; HUP也清理, 覆盖断线.
func ephemeralSessionScript(home, socket, remoteCommand string, interactive bool) string {
	run := `"${SHELL:-/bin/sh}" -l`
	if !interactive {
		run = `"${SHELL:-/bin/sh}" -c ` + shellQuoteSingle(remoteCommand)
	}
	lines := ephemeralDecodeLines(home, socket)
	lines = append(lines,
		`GNUPGHOME=$h; export GNUPGHOME;`,
		ephemeralCleanupFunc,
		`trap 'cleanup; exit 129' HUP;`,
		run+`; rc=$?; cleanup; exit $rc`,
	)
	return remoteShCommand(lines...)
}

// ephemeralSessionPlan: 远端环境就绪之前就能定下的部分.
type ephemeralSessionPlan struct {
	prefix      []string
	command     string
	interactive bool
	addTTY      bool
}

// planEphemeralSession: 只读ssh参数, 定下包装方式; 不碰远端, 不能包装的模式在这里拒绝.
func planEphemeralSession(sshArgs []string, stdinIsTerminal bool) (ephemeralSessionPlan, error) {
	scan := scanSSHUserArgs(sshArgs)
	if scan.doubleDash {
		return ephemeralSessionPlan{}, errors.New("--ephemeral cannot wrap ssh arguments containing --; " + sharedSocketHint)
	}
	if !scan.haveDest {
		return ephemeralSessionPlan{}, errors.New("ssh: no destination given")
	}
	if opt := unsupportedEphemeralOption(scan.letters); opt != "" {
		return ephemeralSessionPlan{}, fmt.Errorf("--ephemeral cannot set GNUPGHOME for a session using %s; "+sharedSocketHint, opt)
	}
	interactive := scan.commandStart == len(sshArgs)
	return ephemeralSessionPlan{
		prefix:      sshArgs[:scan.commandStart],
		command:     strings.Join(sshArgs[scan.commandStart:], " "),
		interactive: interactive,
		addTTY:      interactive && stdinIsTerminal && !scan.letters['t'] && !scan.letters['T'],
	}, nil
}

// wrap: 把计划套到远端环境上; 不再失败.
func (p ephemeralSessionPlan) wrap(home, socket string) []string {
	script := ephemeralSessionScript(home, socket, p.command, p.interactive)
	out := make([]string, 0, len(p.prefix)+2)
	if p.addTTY {
		out = append(out, "-t")
	}
	out = append(out, p.prefix...)
	return append(out, "sh -c "+shellQuoteSingle(script))
}

// unsupportedEphemeralOption: 这些ssh模式不经过可包装的远端shell (或会话生命周期不在这里),
// 设GNUPGHOME没有意义; 报出来让用户退回共享模式, 不静默跳过.
func unsupportedEphemeralOption(letters map[byte]bool) string {
	for _, c := range []byte("NsWO") {
		if letters[c] {
			return "-" + string(c)
		}
	}
	return ""
}

// prepareEphemeralSession: 默认模式: 先在本地定下包装方式, 再在远端建会话环境.
// 返回包装后的ssh参数、远端socket, 以及会话脚本接手前的兜底清理: 会话进程没起来时由
// 调用方调用, 它删掉这次会话的链接与socket; 会话跑起来后的清理归远端脚本自己.
func prepareEphemeralSession(sshArgs []string, skipRemoteCheck bool, stderr io.Writer) ([]string, string, func(), error) {
	if skipRemoteCheck {
		return nil, "", nil, errors.New("--skip-remote-check applies only to the shared socket; " + sharedSocketHint)
	}
	stdinInfo, _ := os.Stdin.Stat()
	plan, err := planEphemeralSession(sshArgs, stdinInfo != nil && stdinInfo.Mode()&os.ModeCharDevice != 0)
	if err != nil {
		return nil, "", nil, err
	}
	fmt.Fprintf(stderr, "gpg-agent-forward: preparing a session-only gpg home on the remote host (ssh may prompt; this gives up after %s)\n", sshQueryTimeout)
	socket, home, err := discoverEphemeralSocket(sshArgs, runSSHCommand)
	if err != nil {
		return nil, "", nil, err
	}
	cleanup := func() {
		// 会话没起来, 用户会看到一条与远端有关的诊断; ssh可能还要再问一次口令.
		fmt.Fprintf(stderr, "gpg-agent-forward: removing the session-only gpg home on the remote host (ssh may prompt)\n")
		cleanupEphemeralSocket(sshArgs, socket, home, runSSHCommand)
	}
	return plan.wrap(home, socket), socket, cleanup, nil
}
