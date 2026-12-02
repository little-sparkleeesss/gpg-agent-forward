package cli

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// 远端安装/会话脚本用gpgconf推导路径, 所以这些用例在装了gpgconf的机器上才真跑.
func requireGPGConf(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("gpgconf"); err != nil {
		t.Skipf("gpgconf is not installed: %v", err)
	}
}

// 给远端命令一个隔离的HOME与XDG_RUNTIME_DIR, 并去掉继承的GNUPGHOME:
// gpgconf按这些值算socket路径, 测试不能碰宿主真实的gpg目录.
func ephemeralTestEnv(t *testing.T) (home, runtimeDir string, env []string) {
	t.Helper()
	home = t.TempDir()
	runtimeDir = t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, ".gnupg"), 0o700); err != nil {
		t.Fatalf("create a test gpg home: %v", err)
	}
	env = append(envWithout("HOME", "XDG_RUNTIME_DIR", "GNUPGHOME"),
		"HOME="+home, "XDG_RUNTIME_DIR="+runtimeDir)
	return home, runtimeDir, env
}

// ephemeralSessionFixture: 会话脚本测试的远端环境: 链接, socket目录与socket文件.
type ephemeralSessionFixture struct {
	home      string
	socketDir string
	socket    string
}

func newEphemeralSessionFixture(t *testing.T) ephemeralSessionFixture {
	t.Helper()
	dir := shortTempDir(t)
	f := ephemeralSessionFixture{
		home:      filepath.Join(dir, "gaf-home"),
		socketDir: filepath.Join(dir, "d.test"),
		socket:    filepath.Join(dir, "d.test", "S.gpg-agent"),
	}
	if err := os.Symlink(t.TempDir(), f.home); err != nil {
		t.Fatalf("create the session home symlink: %v", err)
	}
	if err := os.MkdirAll(f.socketDir, 0o700); err != nil {
		t.Fatalf("create the session socket directory: %v", err)
	}
	if err := os.WriteFile(f.socket, []byte("socket"), 0o600); err != nil {
		t.Fatalf("create the session socket: %v", err)
	}
	return f
}

func writeFakeShell(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fake-shell")
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatalf("write the fake login shell: %v", err)
	}
	return path
}

func ephemeralSessionArgs(t *testing.T, in []string, home, socket string, tty bool) ([]string, error) {
	t.Helper()
	plan, err := planEphemeralSession(in, tty)
	if err != nil {
		return nil, err
	}
	return plan.wrap(home, socket), nil
}

// 有些环境 (例如容器里的root, 没有/run/user/<uid>) 把自定义homedir的socket放回
// homedir本身, 那样会话隔离不可能成立, 安装命令会拒绝; 这些用例跟着跳过.
func requireEphemeralIsolation(t *testing.T, env []string, home string) {
	t.Helper()
	probe := exec.Command("gpgconf", "--list-dirs", "agent-socket")
	probe.Env = append(env, "GNUPGHOME="+filepath.Join(home, ".gnupg"))
	out, err := probe.Output()
	if err != nil {
		t.Skipf("gpgconf could not resolve a custom-home socket: %v", err)
	}
	if strings.HasPrefix(strings.TrimSpace(string(out)), filepath.Join(home, ".gnupg")+"/") {
		t.Skip("this environment puts a custom gpg home's socket inside the home; ephemeral mode cannot isolate here")
	}
}

func TestRemoteEphemeralSetupCommandIsOneLineUnderSh(t *testing.T) {
	// 与其它远端命令同理: 登录shell可能是csh/tcsh, 跨行的引号串它直接拒绝.
	cmd := remoteEphemeralSetup("0123456789abcdef")
	if strings.ContainsAny(cmd, "\n\r") {
		t.Errorf("command %q spans lines, which the remote login shell refuses to parse", cmd)
	}
}

func TestRemoteEphemeralSetupCreatesASessionHome(t *testing.T) {
	requireShell(t)
	requireGPGConf(t)
	home, runtimeDir, env := ephemeralTestEnv(t)
	requireEphemeralIsolation(t, env, home)

	cmd := exec.Command("sh", "-c", remoteEphemeralSetup("0123456789abcdef"))
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("setting up the session home failed: %v (output %q)", err, out)
	}
	socket, link, err := parseEphemeralSetup(string(out))
	if err != nil {
		t.Fatalf("parseEphemeralSetup(%q) = %v", out, err)
	}
	if want := runtimeDir + "/gaf-0123456789abcdef"; link != want {
		t.Errorf("session home = %q, want %q", link, want)
	}
	target, err := os.Readlink(link)
	if err != nil {
		t.Fatalf("the session home is not a symlink: %v", err)
	}
	if want := filepath.Join(home, ".gnupg"); target != want {
		t.Errorf("session home points at %q, want %q", target, want)
	}
	if !filepath.IsAbs(socket) || !strings.HasSuffix(socket, "/S.gpg-agent") {
		t.Errorf("session socket = %q, want an absolute path ending in /S.gpg-agent", socket)
	}
	if strings.HasPrefix(socket, filepath.Join(home, ".gnupg")+"/") {
		t.Errorf("session socket %q is inside the real gpg home", socket)
	}
	dir := filepath.Dir(socket)
	info, err := os.Stat(dir)
	if err != nil {
		t.Fatalf("the session socket directory does not exist: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o700 {
		t.Errorf("session socket directory mode = %o, want 700", got)
	}
	if _, err := os.Lstat(socket); !os.IsNotExist(err) {
		t.Errorf("session socket %q already exists: %v", socket, err)
	}

	// gpg按GNUPGHOME算出来的路径必须正是安装命令报告的那一个.
	check := exec.Command("gpgconf", "--list-dirs", "agent-socket")
	check.Env = append(env, "GNUPGHOME="+link)
	got, err := check.Output()
	if err != nil {
		t.Fatalf("gpgconf could not resolve the session socket: %v", err)
	}
	if strings.TrimSpace(string(got)) != socket {
		t.Errorf("gpgconf reports %q, want %q", strings.TrimSpace(string(got)), socket)
	}

	clean := exec.Command("sh", "-c", remoteEphemeralCleanup(socket, link))
	clean.Env = env
	if out, err := clean.CombinedOutput(); err != nil {
		t.Errorf("cleaning up the session home failed: %v (output %q)", err, out)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", link, err)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", dir, err)
	}
}

func TestRemoteEphemeralSetupRunsUnderTcsh(t *testing.T) {
	requireShell(t)
	tcsh, err := exec.LookPath("tcsh")
	if err != nil {
		t.Skipf("tcsh is not installed: %v", err)
	}
	dir := shortTempDir(t)
	fakeHome := filepath.Join(dir, "fake-home")
	fakeRuntime := filepath.Join(dir, "fake-runtime")
	sessionRuntime := filepath.Join(dir, "session-runtime")
	bin := filepath.Join(dir, "bin")
	for _, d := range []string{fakeHome, fakeRuntime, sessionRuntime, bin} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("create %s: %v", d, err)
		}
	}
	// 假gpgconf只给出两套路径, 让用例专注于tcsh下的引号与语法.
	fake := `#!/bin/sh
case "$1 $2" in
  "--list-dirs homedir") printf '%s\n' "$FAKE_HOME" ;;
  "--list-dirs agent-socket")
    if [ -n "$GNUPGHOME" ]; then printf '%s\n' "$FAKE_RUNTIME/d.session/S.gpg-agent"; else printf '%s\n' "$FAKE_RUNTIME/S.gpg-agent"; fi ;;
  *) exit 1 ;;
esac
`
	if err := os.WriteFile(filepath.Join(bin, "gpgconf"), []byte(fake), 0o755); err != nil {
		t.Fatalf("write the fake gpgconf: %v", err)
	}
	env := append(envWithout("HOME", "XDG_RUNTIME_DIR", "GNUPGHOME", "PATH", "FAKE_HOME", "FAKE_RUNTIME"),
		"HOME="+fakeHome,
		"XDG_RUNTIME_DIR="+sessionRuntime,
		"FAKE_HOME="+fakeHome,
		"FAKE_RUNTIME="+fakeRuntime,
		"PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"),
	)

	cmd := exec.Command(tcsh, "-f", "-c", remoteEphemeralSetup("fedcba9876543210"))
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("tcsh could not run the setup command: %v (output %q)", err, out)
	}
	socket, link, err := parseEphemeralSetup(string(out))
	if err != nil {
		t.Fatalf("parseEphemeralSetup(%q) = %v", out, err)
	}
	if want := filepath.Join(fakeRuntime, "d.session", "S.gpg-agent"); socket != want {
		t.Errorf("session socket = %q, want %q", socket, want)
	}
	if want := filepath.Join(sessionRuntime, "gaf-fedcba9876543210"); link != want {
		t.Errorf("session home = %q, want %q", link, want)
	}
	clean := exec.Command(tcsh, "-f", "-c", remoteEphemeralCleanup(socket, link))
	clean.Env = env
	if out, err := clean.CombinedOutput(); err != nil {
		t.Errorf("tcsh could not run the cleanup command: %v (output %q)", err, out)
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", link, err)
	}
	if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", filepath.Dir(socket), err)
	}
}

func TestEphemeralSessionWrapperRunsUnderTcsh(t *testing.T) {
	requireShell(t)
	tcsh, err := exec.LookPath("tcsh")
	if err != nil {
		t.Skipf("tcsh is not installed: %v", err)
	}
	f := newEphemeralSessionFixture(t)
	fakeShell := writeFakeShell(t, "printf 'GNUPGHOME=%s\\n' \"$GNUPGHOME\"\n")
	args, err := ephemeralSessionArgs(t, []string{"host"}, f.home, f.socket, false)
	if err != nil {
		t.Fatalf("planEphemeralSession() error = %v", err)
	}
	cmd := exec.Command(tcsh, "-f", "-c", args[len(args)-1])
	cmd.Env = append(envWithout("SHELL"), "SHELL="+fakeShell)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("tcsh could not run the wrapped login shell: %v (output %q)", err, out)
	}
	if want := "GNUPGHOME=" + f.home; strings.TrimSpace(string(out)) != want {
		t.Errorf("login shell saw %q, want %q", strings.TrimSpace(string(out)), want)
	}
	if _, err := os.Lstat(f.home); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", f.home, err)
	}
	if _, err := os.Stat(f.socket); !os.IsNotExist(err) {
		t.Errorf("session socket %q was not removed: %v", f.socket, err)
	}
	if _, err := os.Stat(f.socketDir); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", f.socketDir, err)
	}
}

func TestEphemeralSessionWrapperSetsGNUPGHOMEAndCleansUp(t *testing.T) {
	requireShell(t)
	f := newEphemeralSessionFixture(t)

	args, err := ephemeralSessionArgs(t, []string{"host", `printf '%s\n' "$GNUPGHOME"`}, f.home, f.socket, false)
	if err != nil {
		t.Fatalf("planEphemeralSession() error = %v", err)
	}
	cmd := exec.Command("sh", "-c", args[len(args)-1])
	cmd.Env = append(envWithout("SHELL"), "SHELL=/bin/sh")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running the wrapped command failed: %v (output %q)", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != f.home {
		t.Errorf("GNUPGHOME seen by the command = %q, want %q", got, f.home)
	}
	if _, err := os.Lstat(f.home); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", f.home, err)
	}
	if _, err := os.Stat(f.socket); !os.IsNotExist(err) {
		t.Errorf("session socket %q was not removed: %v", f.socket, err)
	}
	if _, err := os.Stat(f.socketDir); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", f.socketDir, err)
	}
}

func TestEphemeralSessionWrapperRunsALoginShell(t *testing.T) {
	requireShell(t)
	f := newEphemeralSessionFixture(t)
	fakeShell := writeFakeShell(t, "printf 'GNUPGHOME=%s\\n' \"$GNUPGHOME\"\n")

	args, err := ephemeralSessionArgs(t, []string{"host"}, f.home, f.socket, true)
	if err != nil {
		t.Fatalf("planEphemeralSession() error = %v", err)
	}
	cmd := exec.Command("sh", "-c", args[len(args)-1])
	cmd.Env = append(envWithout("SHELL"), "SHELL="+fakeShell)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running the wrapped login shell failed: %v (output %q)", err, out)
	}
	if want := "GNUPGHOME=" + f.home; strings.TrimSpace(string(out)) != want {
		t.Errorf("login shell saw %q, want %q", strings.TrimSpace(string(out)), want)
	}
	if _, err := os.Lstat(f.home); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", f.home, err)
	}
	if _, err := os.Stat(f.socket); !os.IsNotExist(err) {
		t.Errorf("session socket %q was not removed: %v", f.socket, err)
	}
	if _, err := os.Stat(f.socketDir); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", f.socketDir, err)
	}
}

func TestPlanEphemeralSessionWrapsTheRemoteCommand(t *testing.T) {
	const home = "/run/user/1000/gaf-test"
	const socket = "/run/user/1000/gnupg/d.test/S.gpg-agent"
	tests := []struct {
		name string
		in   []string
		tty  bool
		want []string
		err  bool
	}{
		{"interactive on a terminal", []string{"host"}, true, []string{"-t", "host", "sh -c "}, false},
		{"interactive without a terminal", []string{"host"}, false, []string{"host", "sh -c "}, false},
		{"interactive with -T", []string{"host", "-T"}, true, []string{"host", "-T", "sh -c "}, false},
		{"interactive with an explicit -t", []string{"host", "-t"}, true, []string{"host", "-t", "sh -c "}, false},
		{"command", []string{"host", "echo", "hi"}, true, []string{"host", "sh -c "}, false},
		{"a command argument that looks like an option", []string{"host", "mytool", "-N"}, false, []string{"host", "sh -c "}, false},
		{"an empty remote command", []string{"host", ""}, true, []string{"host", "sh -c "}, false},
		{"options before the destination", []string{"-p", "2222", "host"}, false, []string{"-p", "2222", "host", "sh -c "}, false},
		{"options after the destination", []string{"host", "-p", "2222"}, false, []string{"host", "-p", "2222", "sh -c "}, false},
		{"an option value is not a tty option", []string{"-o", "SetEnv=TTY=1", "host"}, true, []string{"-t", "-o", "SetEnv=TTY=1", "host", "sh -c "}, false},
		{"no destination", []string{}, true, nil, true},
		{"bare stream forwarding", []string{"host", "-W", "x:1"}, true, nil, true},
		{"subsystem", []string{"host", "-s", "sftp"}, true, nil, true},
		{"no remote command", []string{"host", "-N"}, true, nil, true},
		{"arguments after --", []string{"host", "--", "-p", "2222"}, true, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ephemeralSessionArgs(t, tt.in, home, socket, tt.tty)
			if tt.err {
				if err == nil {
					t.Fatalf("planEphemeralSession(%q) error = nil, want an error", tt.in)
				}
				return
			}
			if err != nil {
				t.Fatalf("planEphemeralSession(%q) error = %v", tt.in, err)
			}
			if len(got) != len(tt.want) {
				t.Fatalf("planEphemeralSession(%q) = %q, want %d args", tt.in, got, len(tt.want))
			}
			for i, want := range tt.want {
				if i == len(tt.want)-1 && strings.HasSuffix(want, "sh -c ") {
					if !strings.HasPrefix(got[i], want) || !strings.Contains(got[i], "GNUPGHOME=") {
						t.Errorf("arg %d = %q, want a wrapper setting GNUPGHOME", i, got[i])
					}
					continue
				}
				if got[i] != want {
					t.Errorf("arg %d = %q, want %q", i, got[i], want)
				}
			}
		})
	}
}

func TestRunSSHRejectsSkipRemoteCheckInEphemeralMode(t *testing.T) {
	// 默认模式没有共享路径要检查; 这个开关只对共享模式有意义, 静默忽略会让人以为检查过.
	var errOut bytes.Buffer
	err := Run([]string{"ssh", "--skip-remote-check", "host"}, io.Discard, &errOut)
	if err == nil || !strings.Contains(err.Error(), "only to the shared socket") {
		t.Fatalf("Run(ssh --skip-remote-check) error = %v, want a rejection naming the shared socket", err)
	}
}

func TestRunSSHUsesASessionSocketByDefault(t *testing.T) {
	requireStandInSSH(t)
	requireShell(t)
	const socket = "/run/user/1000/gnupg/d.test/S.gpg-agent"
	const home = "/run/user/1000/gaf-test"
	port, _, _ := startAdoptedRelay(t)
	log := filepath.Join(t.TempDir(), "invocations")
	script := fmt.Sprintf(`echo "$*" >> %s
case "$*" in
  *gpgconf*)
    printf '%%s\n' 'gpg-agent-forward-ephemeral-socket=%s'
    printf '%%s\n' 'gpg-agent-forward-ephemeral-home=%s'
    exit 0
    ;;
esac
exit 0
`, shellQuoteSingle(log), socket, home)
	t.Setenv("PATH", standInSSHPath(t, script))

	var errOut bytes.Buffer
	if err := Run([]string{"ssh", "--port", fmt.Sprint(port), "--socket-file", "/tmp/sock", "host"}, io.Discard, &errOut); err != nil {
		t.Fatalf("Run(ssh) error = %v; diagnostics: %q", err, errOut.String())
	}
	data, err := os.ReadFile(log)
	if err != nil {
		t.Fatalf("read the invocation log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("ssh invocations = %q, want a setup query and the session", lines)
	}
	if !strings.Contains(lines[0], "gpgconf") {
		t.Errorf("first invocation = %q, want the session-home setup", lines[0])
	}
	if !strings.Contains(lines[1], "-R "+socket+":127.0.0.1:") {
		t.Errorf("session invocation = %q, want -R to the session socket", lines[1])
	}
	if !strings.Contains(lines[1], "GNUPGHOME=$h") || !strings.Contains(lines[1], octalEscapes(home)) {
		t.Errorf("session invocation = %q, want the session GNUPGHOME %s (octal-escaped)", lines[1], home)
	}
	if !strings.Contains(lines[1], "trap") {
		t.Errorf("session invocation = %q, want the cleanup trap", lines[1])
	}
	if strings.Contains(errOut.String(), "checking what is at") {
		t.Errorf("diagnostics = %q, want no shared-socket check in the default mode", errOut.String())
	}
}

func TestRunSSHCleansUpTheSessionHomeWhenTheRelayCannotStart(t *testing.T) {
	// 远端环境建好之后relay起不来: 会话脚本从未接手清理, 兜底连接要删掉这次会话的
	// 链接与socket, 否则它们会一直留在远端 (随机名不挡下一次会话, 但仍是残留).
	requireStandInSSH(t)
	const socket = "/run/user/1000/gnupg/d.test/S.gpg-agent"
	const home = "/run/user/1000/gaf-test"

	startHook = func(string, []string) *exec.Cmd {
		return exec.Command("no-such-gpg-agent-forward-relay")
	}
	t.Cleanup(func() { startHook = func(p string, a []string) *exec.Cmd { return exec.Command(p, a...) } })

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	log := filepath.Join(t.TempDir(), "invocations")
	script := fmt.Sprintf(`echo "$*" >> %s
case "$*" in
  *gpgconf*)
    printf '%%s\n' 'gpg-agent-forward-ephemeral-socket=%s'
    printf '%%s\n' 'gpg-agent-forward-ephemeral-home=%s'
    ;;
esac
exit 0
`, shellQuoteSingle(log), socket, home)
	t.Setenv("PATH", standInSSHPath(t, script))

	var errOut bytes.Buffer
	err = Run([]string{"ssh", "--port", fmt.Sprint(port), "--socket-file", "/tmp/sock", "host"}, io.Discard, &errOut)
	if err == nil {
		t.Fatal("Run(ssh) error = nil, want the relay start failure reported")
	}

	data, rerr := os.ReadFile(log)
	if rerr != nil {
		t.Fatalf("read the invocation log: %v", rerr)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("ssh invocations = %q, want the setup and the fallback cleanup", lines)
	}
	if !strings.Contains(lines[0], "gpgconf") {
		t.Errorf("first invocation = %q, want the session-home setup", lines[0])
	}
	if !strings.Contains(lines[1], "cleanup") {
		t.Errorf("second invocation = %q, want the fallback cleanup", lines[1])
	}
	if !strings.Contains(lines[1], octalEscapes(home)) || !strings.Contains(lines[1], octalEscapes(socket)) {
		t.Errorf("cleanup invocation = %q, want the session home %s and socket %s (octal-escaped)", lines[1], home, socket)
	}
	if strings.Contains(lines[1], "-R ") {
		t.Errorf("cleanup invocation = %q, want no forwarding: the fallback connection must not publish the socket again", lines[1])
	}
	if !strings.Contains(errOut.String(), "removing the session-only gpg home") {
		t.Errorf("diagnostics = %q, want the fallback cleanup announced", errOut.String())
	}
}

func TestRunSSHCleansUpTheSessionHomeWhenSSHCannotStart(t *testing.T) {
	// ssh进程都没起来 (这里的替身在建好远端环境后删掉了自己): 会话脚本同样没接手,
	// 兜底清理仍要尝试; ssh已经不在, 清理失败不影响用户看到启动错误.
	requireStandInSSH(t)
	const socket = "/run/user/1000/gnupg/d.test/S.gpg-agent"
	const home = "/run/user/1000/gaf-test"

	dir := t.TempDir()
	log := filepath.Join(dir, "invocations")
	script := fmt.Sprintf(`#!/bin/sh
echo "$*" >> %s
case "$*" in
  *gpgconf*)
    printf '%%s\n' 'gpg-agent-forward-ephemeral-socket=%s'
    printf '%%s\n' 'gpg-agent-forward-ephemeral-home=%s'
    /bin/mv "$0" "$0.gone"
    ;;
esac
exit 0
`, shellQuoteSingle(log), socket, home)
	if err := os.WriteFile(filepath.Join(dir, "ssh"), []byte(script), 0o755); err != nil {
		t.Fatalf("write the stand-in ssh: %v", err)
	}
	// 只有这个目录: 替身删掉自己后, 会话的ssh连可执行文件都找不到.
	t.Setenv("PATH", dir)

	port, _, _ := startAdoptedRelay(t)

	var errOut bytes.Buffer
	err := Run([]string{"ssh", "--port", fmt.Sprint(port), "--socket-file", "/tmp/sock", "host"}, io.Discard, &errOut)
	if err == nil {
		t.Fatal("Run(ssh) error = nil, want the failed ssh start reported")
	}
	if !strings.Contains(errOut.String(), "removing the session-only gpg home") {
		t.Errorf("diagnostics = %q, want the fallback cleanup attempted", errOut.String())
	}

	// 清理连接也起不来 (ssh已经删掉), 所以日志里只有建环境那一次.
	data, rerr := os.ReadFile(log)
	if rerr != nil {
		t.Fatalf("read the invocation log: %v", rerr)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "gpgconf") {
		t.Errorf("ssh invocations = %q, want only the session-home setup", lines)
	}
}
