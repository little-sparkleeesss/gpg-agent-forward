package cli

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gpg-agent-forward/internal/relaylock"
	"gpg-agent-forward/internal/winpeer"
)

// 要一个当下空闲的端口: doctor的端口段与socket文件段无关, 不关心它的用例也得给个
// 合法端口 - `--port 0`现在自己就是一条失败的检查.
func freePort(t *testing.T) int {
	t.Helper()
	port, err := freeLoopbackPort()
	if err != nil {
		t.Fatalf("reserve a free loopback port: %v", err)
	}
	return port
}

func doctorOutput(t *testing.T, socketFile string, port int) (string, error) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	err := runDoctor([]string{"--socket-file", socketFile, "--port", fmt.Sprint(port)}, &stdout, &stderr)
	return stdout.String(), err
}

func fakeAgentFile(t *testing.T, greeting string, drop bool) (path string, nonce []byte) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })

	nonce = make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		t.Fatalf("nonce: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				got := make([]byte, 16)
				if _, err := readFull(c, got); err != nil {
					return
				}
				if string(got) != string(nonce) || drop {
					return
				}
				c.Write([]byte(greeting))
			}()
		}
	}()

	dir := t.TempDir()
	path = filepath.Join(dir, "S.gpg-agent.extra")
	body := append([]byte(fmt.Sprintf("%d\n", ln.Addr().(*net.TCPAddr).Port)), nonce...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write socket file: %v", err)
	}
	return path, nonce
}

func readFull(c net.Conn, buf []byte) (int, error) {
	n := 0
	for n < len(buf) {
		m, err := c.Read(buf[n:])
		if err != nil {
			return n, err
		}
		n += m
	}
	return n, nil
}

func TestProbeAgentReportsGreeting(t *testing.T) {
	greeting := "OK Pleased to meet you, process 1234\n"
	path, _ := fakeAgentFile(t, greeting, false)

	got, err := ProbeAgent(path)
	if err != nil {
		t.Fatalf("ProbeAgent() error = %v", err)
	}
	if !strings.Contains(got, "OK Pleased to meet you") {
		t.Errorf("ProbeAgent() greeting = %q, want the agent greeting", got)
	}
}

func TestProbeAgentErrorsWhenNonceRejected(t *testing.T) {
	// agent断开连接说明nonce不匹配, 这正是socket文件已过期的症状.
	path, _ := fakeAgentFile(t, "OK\n", true)

	if _, err := ProbeAgent(path); err == nil {
		t.Error("ProbeAgent() error = nil, want an error when the agent drops the connection")
	}
}

func TestProbeAgentErrorsOnMalformedSocketFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "S.gpg-agent.extra")
	if err := os.WriteFile(path, []byte("nonsense\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := ProbeAgent(path); err == nil {
		t.Error("ProbeAgent() error = nil, want an error for a malformed socket file")
	}
}

func TestProbeAgentErrorsWhenAgentNotListening(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "S.gpg-agent.extra")
	body := append([]byte(fmt.Sprintf("%d\n", port)), make([]byte, 16)...)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if _, err := ProbeAgent(path); err == nil {
		t.Error("ProbeAgent() error = nil, want an error when nothing is listening")
	}
}

func TestDescribeSocketFile(t *testing.T) {
	path, nonce := fakeAgentFile(t, "OK\n", false)

	desc, err := DescribeSocketFile(path)
	if err != nil {
		t.Fatalf("DescribeSocketFile() error = %v", err)
	}
	if !strings.Contains(desc, path) {
		t.Errorf("description %q should name the file", desc)
	}
	if strings.Contains(desc, fmt.Sprintf("%x", nonce)) {
		t.Error("description leaks the nonce; it must not be printed")
	}
}

func TestSelfPeerCheckResultAcceptsVerdicts(t *testing.T) {
	if err := selfPeerCheckResult(nil); err != nil {
		t.Errorf("selfPeerCheckResult(nil) = %v, want nil (the peer was allowed)", err)
	}
	// 拒绝peer是策略在工作, 不是失败.
	if err := selfPeerCheckResult(winpeer.ErrPeerNotAllowed); err != nil {
		t.Errorf("selfPeerCheckResult(ErrPeerNotAllowed) = %v, want nil", err)
	}
}

func TestSelfPeerCheckResultReportsNoVerdict(t *testing.T) {
	// 身份识别失败即得不出结论; 错误向上返回让doctor失败: 识别不了peer的relay会拒绝
	// 每一个真实连接.
	lookupErr := errors.New("winpeer: no TCP table entry for 127.0.0.1:1 -> 127.0.0.1:2")
	if err := selfPeerCheckResult(lookupErr); !errors.Is(err, lookupErr) {
		t.Errorf("selfPeerCheckResult() = %v, want the lookup error back", err)
	}
}

func TestDoctorFailsWhenTheLivePeerCheckReachesNoVerdict(t *testing.T) {
	// live腿告诉用户本机能否识别ssh客户端; 得不出结论时relay会拒绝所有真实连接,
	// 这里报`all checks passed`会让用户以为一切正常, 而每个ssh会话随后都会失败.
	origSupported, origHook := peerCheckSupported, allowPeerHook
	t.Cleanup(func() { peerCheckSupported, allowPeerHook = origSupported, origHook })
	peerCheckSupported = func() bool { return true }
	allowPeerHook = func(net.Conn) error {
		return errors.New("winpeer: no TCP table entry for the peer")
	}

	path, _ := fakeAgentFile(t, "OK\n", false)

	var stdout, stderr bytes.Buffer
	err := runDoctor([]string{"--socket-file", path, "--port", fmt.Sprint(freePort(t))}, &stdout, &stderr)
	if err == nil {
		t.Fatal("runDoctor() = nil, want a failure when the live peer check reaches no verdict")
	}
	out := stdout.String()
	if !strings.Contains(out, "FAIL") || !strings.Contains(out, "live") {
		t.Errorf("doctor output = %q, want a FAIL naming the live peer check", out)
	}
	if strings.Contains(out, "all checks passed") {
		t.Errorf("doctor reported success while the live peer check reached no verdict: %q", out)
	}
}

// `TestSelfPeerCheckSeparatesPolicyFromLive`只断言策略检查不误报: 支持它的平台上策略
// 失败会让测试失败, 非Windows下策略是no-op; live腿的错误被丢弃, 不在断言之列.
func TestSelfPeerCheckSeparatesPolicyFromLive(t *testing.T) {
	policyErr, liveErr := selfPeerCheck()
	if peerCheckSupported() {
		if policyErr != nil {
			t.Fatalf("peerPolicyCheck() failed on a supported platform: %v", policyErr)
		}
		return
	}
	if policyErr != nil {
		t.Errorf("policy error off Windows = %v, want nil (there is no policy)", policyErr)
	}
	_ = liveErr // live腿有没有结论都可以
}

func TestDoctorReportsPeerCheckNAOffWindows(t *testing.T) {
	if peerCheckSupported() {
		// 策略存在时doctor直接跑检查而不是报n/a, 所以n/a分支在这里观察不到.
		t.Skip("the peer check is supported on this platform")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "S.gpg-agent.extra")
	if err := os.WriteFile(path, []byte("nonsense\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}

	var stdout, stderr bytes.Buffer
	err := runDoctor([]string{"--socket-file", path, "--port", fmt.Sprint(freePort(t))}, &stdout, &stderr)
	if err == nil {
		t.Fatal("runDoctor() = nil, want an error for a malformed socket file")
	}
	out := stdout.String()
	if strings.Contains(out, "peer check available") {
		t.Errorf("doctor output claims a peer check passed: %q", out)
	}
	if !strings.Contains(out, "n/a") || !strings.Contains(out, "peer check") {
		t.Errorf("doctor output should report the peer check as n/a off Windows, got %q", out)
	}
}

func TestDoctorRejectsPortsOutsideTheRange(t *testing.T) {
	// serve/ensure/ssh都先过ValidatePort, 所以doctor对70000必须报失败, 不能读成端口空闲.
	for _, port := range []string{"0", "-1", "65536", "70000"} {
		t.Run(port, func(t *testing.T) {
			path, _ := fakeAgentFile(t, "OK\n", false)

			var stdout, stderr bytes.Buffer
			err := runDoctor([]string{"--socket-file", path, "--port", port}, &stdout, &stderr)
			if err == nil {
				t.Fatalf("runDoctor(--port %s) = nil, want a failure for a port the other commands reject", port)
			}
			out := stdout.String()
			if !strings.Contains(out, "FAIL") || !strings.Contains(out, "range") {
				t.Errorf("doctor output = %q, want a FAIL naming the port range", out)
			}
			if strings.Contains(out, "is free for the relay") {
				t.Errorf("doctor called an invalid port free for the relay: %q", out)
			}
			if strings.Contains(out, "all checks passed") {
				t.Errorf("doctor reported success for --port %s: %q", port, out)
			}
		})
	}
}

func TestDoctorNotesARelayForThisSocketFile(t *testing.T) {
	// 端口上是本socket文件的中继时会被ensure/ssh复用, 不是失败.
	path, _ := fakeAgentFile(t, "OK\n", false)
	port := startFakeRelay(t, relaylock.Info{SocketFile: path})
	addr := fmt.Sprintf("127.0.0.1:%d", port)

	out, err := doctorOutput(t, path, port)
	if err != nil {
		t.Fatalf("runDoctor() error = %v, want success when a relay for this socket file is listening; output: %q",
			err, out)
	}
	if !strings.Contains(out, "note") || !strings.Contains(out, "already listening on "+addr) {
		t.Errorf("doctor output = %q, want a note that a relay for this socket file is listening on %s", out, addr)
	}
	if !strings.Contains(out, "all checks passed") {
		t.Errorf("doctor did not report success: %q", out)
	}
}

func TestDoctorFailsWhenThePortServesAnotherSocketFile(t *testing.T) {
	// 端口上是一个为别的socket文件服务的中继: serve/ensure随后都会拒绝复用它, 只报note
	// 会让用户以为检查通过.
	path, _ := fakeAgentFile(t, "OK\n", false)
	other := filepath.Join(t.TempDir(), "S.gpg-agent.extra")
	port := startFakeRelay(t, relaylock.Info{SocketFile: other})

	out, err := doctorOutput(t, path, port)
	if err == nil {
		t.Fatal("runDoctor() = nil, want a failure when the port serves a relay for another socket file")
	}
	if !strings.Contains(out, "FAIL") || !strings.Contains(out, other) {
		t.Errorf("doctor output = %q, want a FAIL naming the socket file the relay serves", out)
	}
	if strings.Contains(out, "all checks passed") {
		t.Errorf("doctor reported success while the port serves another socket file: %q", out)
	}
}

func TestDoctorFailsWhenSomethingElseHoldsThePort(t *testing.T) {
	// 端口有应答但没人持身份锁: 占着它的不是本工具的中继, 既不能复用也顶不掉.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	port := ln.Addr().(*net.TCPAddr).Port

	path, _ := fakeAgentFile(t, "OK\n", false)

	out, err := doctorOutput(t, path, port)
	if err == nil {
		t.Fatal("runDoctor() = nil, want a failure when the port is held by something that is not a relay")
	}
	if !strings.Contains(out, "FAIL") || !strings.Contains(out, "not a gpg-agent-forward relay") {
		t.Errorf("doctor output = %q, want a FAIL saying the port is held by something that is not a relay", out)
	}
	if strings.Contains(out, "all checks passed") {
		t.Errorf("doctor reported success while a foreign process holds the port: %q", out)
	}
}

func TestDoctorReportsAFreePort(t *testing.T) {
	path, _ := fakeAgentFile(t, "OK\n", false)
	port := freePort(t)

	out, err := doctorOutput(t, path, port)
	if err != nil {
		t.Fatalf("runDoctor() error = %v, want success for a free port; output: %q", err, out)
	}
	if !strings.Contains(out, "is free for the relay") {
		t.Errorf("doctor output = %q, want a note that the port is free for the relay", out)
	}
}
