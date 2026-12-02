package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"

	"gpg-agent-forward/internal/nonce"
	"gpg-agent-forward/internal/winpeer"
)

// `ProbeAgent`用与relay相同的路径完成agent握手并返回Assuan greeting, 不需要gpg和远端
// 主机. 失败消息说明哪一步失败: 是agent没在跑, 还是socket文件已过期.
func ProbeAgent(socketFile string) (string, error) {
	data, err := os.ReadFile(socketFile)
	if err != nil {
		return "", fmt.Errorf("reading socket file: %w", err)
	}
	info, err := nonce.Parse(data)
	if err != nil {
		return "", err
	}

	addr := fmt.Sprintf("127.0.0.1:%d", info.Port)
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return "", fmt.Errorf("connecting to agent at %s: %w", addr, err)
	}
	defer c.Close()

	if _, err := c.Write(info.Nonce[:]); err != nil {
		return "", fmt.Errorf("sending nonce: %w", err)
	}
	// nonce不对时agent直接断开不吭声, 这里读失败即握手被拒.
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return "", err
	}
	buf := make([]byte, 256)
	n, err := c.Read(buf)
	if n > 0 {
		return string(buf[:n]), nil
	}
	if err != nil {
		return "", fmt.Errorf("agent did not answer after the nonce: %w "+
			"(the socket file may be stale; restarting gpg-agent regenerates it)", err)
	}
	return "", errors.New("agent closed the connection without a greeting")
}

// `DescribeSocketFile`摘要socket文件, 不泄露nonce.
func DescribeSocketFile(socketFile string) (string, error) {
	data, err := os.ReadFile(socketFile)
	if err != nil {
		return "", fmt.Errorf("reading socket file: %w", err)
	}
	info, err := nonce.Parse(data)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%s: %d bytes, agent port %d, nonce present (%d bytes)",
		socketFile, len(data), info.Port, len(info.Nonce)), nil
}

// `runDoctor`报告relay会看到什么, 让Windows专属部分能在实际运行的机器上诊断.
func runDoctor(args []string, stdout, stderr io.Writer) error {
	fs := newFlagSet("doctor", stderr)
	socketFile := fs.String("socket-file", defaultSocketFile(), "Windows gpg-agent socket file")
	port := fs.Int("port", DefaultRelayPort, "loopback port the relay would use")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ok := true
	report := func(label string, err error, detail string) {
		if err != nil {
			ok = false
			fmt.Fprintf(stdout, "  FAIL  %s: %v\n", label, err)
			return
		}
		fmt.Fprintf(stdout, "  ok    %s%s\n", label, detail)
	}

	fmt.Fprintln(stdout, "socket file defaults")
	fmt.Fprintf(stdout, "  LOCALAPPDATA = %q\n", os.Getenv("LOCALAPPDATA"))
	fmt.Fprintf(stdout, "  socket file  = %s\n", *socketFile)

	fmt.Fprintln(stdout, "checks")
	desc, err := DescribeSocketFile(*socketFile)
	report("socket file parses", err, " ("+desc+")")
	if err == nil {
		greeting, gErr := ProbeAgent(*socketFile)
		report("agent handshake", gErr, " ("+trimGreeting(greeting)+")")
	}

	// peer策略只存在于Windows relay, 非Windows报n/a: 否则等于说没测过的策略已验证.
	if peerCheckSupported() {
		policyErr, liveErr := selfPeerCheck()
		report("peer check", policyErr, "")
		// live腿是真检查不是note: 得不出结论说明本机识别不了peer, 正是relay拒绝所有真实连接
		// 的状态; 这里报`all checks passed`会让用户以为一切正常, 而每个ssh会话随后都会失败.
		report("peer check on a live connection", liveErr, "")
	} else {
		fmt.Fprintln(stdout, "  n/a   peer check (Windows only)")
	}

	// 非法端口先拦下: 对70000拨号必然失败, 会被误读成端口空闲. 端口有应答也不够:
	// 监听者可能是本socket文件的relay (可复用), 也可能不是, 身份锁才是证据.
	if err := ValidatePort(*port); err != nil {
		report("relay port", err, "")
	} else {
		addr := fmt.Sprintf("127.0.0.1:%d", *port)
		reusable, relayErr := relayForSocketFile(addr, *socketFile)
		switch {
		case errors.Is(relayErr, errRelayIdentityMissing):
			// 有应答但没人持身份锁: 占着端口的东西不是本工具的中继, 复用它就是猜.
			report("relay port", fmt.Errorf(
				"something that is not a gpg-agent-forward relay is already listening on %s", addr), "")
		case relayErr != nil:
			// 锁在而元数据不可读, 或中继服务的是别的socket文件: 正是serve/ensure会得的报错.
			report("relay port", relayErr, "")
		case reusable:
			fmt.Fprintf(stdout, "  note  a relay for this socket file is already listening on %s\n", addr)
		default:
			fmt.Fprintf(stdout, "  note  %s is free for the relay\n", addr)
		}
	}

	if !ok {
		return errors.New("doctor found problems (see above)")
	}
	fmt.Fprintln(stdout, "all checks passed")
	return nil
}

func trimGreeting(s string) string {
	s = trimTrailingNewline(s)
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

func trimTrailingNewline(s string) string {
	for len(s) > 0 && (s[len(s)-1] == '\n' || s[len(s)-1] == '\r') {
		s = s[:len(s)-1]
	}
	return s
}

// `selfPeerCheck`让doctor报告peer策略是否真的在工作; 返回的策略错误和live腿的错误都
// 必须让doctor失败. 策略对合成peer检查: 活体探测证明不了它 - 本进程自己的连接按设计
// 总是放行, 无论比较是否写反都返回nil. live腿不得结论意味着relay会拒绝本机所有真实连接.
func selfPeerCheck() (policyErr, liveErr error) {
	if err := peerPolicyCheck(); err != nil {
		return err, nil
	}
	return nil, selfPeerCheckConn()
}

// `selfPeerCheckConn`对本进程自连的连接跑peer检查, 只有得不出结论才报错.
func selfPeerCheckConn() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer ln.Close()

	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		errCh <- selfPeerCheckResult(allowPeer(c))
	}()

	c, err := net.DialTimeout("tcp", ln.Addr().String(), 3*time.Second)
	if err != nil {
		return err
	}
	defer c.Close()

	select {
	case err := <-errCh:
		return err
	case <-time.After(5 * time.Second):
		return errors.New("peer check did not return")
	}
}

// `selfPeerCheckResult`: 有结论 (`nil`放行, `ErrPeerNotAllowed`识别后拒绝) 返回nil;
// 其他错误即没结论 (查询或身份失败), 交doctor失败处理: 没结论所有连接都过不去.
func selfPeerCheckResult(err error) error {
	if err == nil || errors.Is(err, winpeer.ErrPeerNotAllowed) {
		return nil
	}
	return err
}
