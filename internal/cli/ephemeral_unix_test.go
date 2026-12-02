//go:build !windows

package cli

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 端到端: 安装命令算出的路径 + 包装脚本设置的GNUPGHOME, 让真的gpg客户端连到那个socket.
// 这里用一个假Assuan服务器代替sshd的-R监听; 证明的是会话内gpg确实会去找会话路径.
func TestEphemeralSessionReachesTheSessionSocket(t *testing.T) {
	requireShell(t)
	requireGPGConf(t)
	if _, err := exec.LookPath("gpg-connect-agent"); err != nil {
		t.Skipf("gpg-connect-agent is not installed: %v", err)
	}
	home, _, env := ephemeralTestEnv(t)
	requireEphemeralIsolation(t, env, home)

	setup := exec.Command("sh", "-c", remoteEphemeralSetup("0123456789abcdef"))
	setup.Env = env
	out, err := setup.CombinedOutput()
	if err != nil {
		t.Fatalf("setting up the session home failed: %v (output %q)", err, out)
	}
	socket, link, err := parseEphemeralSetup(string(out))
	if err != nil {
		t.Fatalf("parseEphemeralSetup(%q) = %v", out, err)
	}
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatalf("listen on the session socket %s: %v", socket, err)
	}
	defer listener.Close()
	seen := make(chan struct{}, 1)
	go func() {
		c, err := listener.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = c.Write([]byte("OK Pleased to meet you\n"))
		r := bufio.NewReader(c)
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			select {
			case seen <- struct{}{}:
			default:
			}
			if strings.HasPrefix(line, "GETINFO") {
				_, _ = c.Write([]byte("D 2.4.9\nOK\n"))
			} else {
				_, _ = c.Write([]byte("OK\n"))
			}
			if strings.HasPrefix(line, "BYE") {
				return
			}
		}
	}()

	command := `gpg-connect-agent --no-ext-connect -q 'GETINFO version' /bye`
	args, err := ephemeralSessionArgs(t, []string{"host", command}, link, socket, false)
	if err != nil {
		t.Fatalf("planEphemeralSession() error = %v", err)
	}
	cmd := exec.Command("sh", "-c", args[len(args)-1])
	cmd.Env = append(append([]string{}, env...), "SHELL=/bin/sh")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("gpg-connect-agent inside the session failed: %v (output %q)", err, out)
	}
	select {
	case <-seen:
	case <-time.After(2 * time.Second):
		t.Fatal("the session socket never saw an Assuan command")
	}
	if _, err := os.Lstat(link); !os.IsNotExist(err) {
		t.Errorf("session home %q was not removed: %v", link, err)
	}
	if _, err := os.Stat(filepath.Dir(socket)); !os.IsNotExist(err) {
		t.Errorf("session socket directory %q was not removed: %v", filepath.Dir(socket), err)
	}
}

// 会话被断线时 sshd 给会话进程发HUP; 包装脚本必须在那条路上也清掉链接与socket,
// 否则残留会挡住同一路径的下一次使用.
func TestEphemeralSessionWrapperCleansUpOnHangup(t *testing.T) {
	f := newEphemeralSessionFixture(t)
	ready := filepath.Join(t.TempDir(), "ready")
	fakeShell := writeFakeShell(t, fmt.Sprintf(": > %s\nsleep 30\n", shellQuoteSingle(ready)))

	args, err := ephemeralSessionArgs(t, []string{"host"}, f.home, f.socket, false)
	if err != nil {
		t.Fatalf("planEphemeralSession() error = %v", err)
	}
	cmd := exec.Command("sh", "-c", args[len(args)-1])
	cmd.Env = append(envWithout("SHELL"), "SHELL="+fakeShell)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatalf("start the wrapped login shell: %v", err)
	}
	done := make(chan struct{})
	var waitErr error
	go func() {
		waitErr = cmd.Wait()
		close(done)
	}()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	})

	waitUntil(t, func() bool {
		if _, err := os.Stat(ready); err == nil {
			return true
		}
		select {
		case <-done:
			t.Fatalf("wrapper exited before the shell started: %v", waitErr)
		default:
		}
		return false
	}, "the fake shell never started")
	if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP); err != nil {
		t.Fatalf("send SIGHUP to the session process group: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the wrapper did not exit after SIGHUP")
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
