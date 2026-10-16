package cli

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestBuildSSHArgsInsertsRemoteForward(t *testing.T) {
	got := BuildSSHArgs(
		[]string{"-p", "22", "dev@example.com"},
		"/run/user/1000/gnupg/S.gpg-agent",
		29173,
	)
	want := []string{
		"-o", "ClearAllForwardings=no",
		"-R", "/run/user/1000/gnupg/S.gpg-agent:127.0.0.1:29173",
		"-o", "ExitOnForwardFailure=yes",
		"-p", "22", "dev@example.com",
	}
	if len(got) != len(want) {
		t.Fatalf("BuildSSHArgs() = %q, want %q", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("arg %d = %q, want %q", i, got[i], want[i])
		}
	}
}

func TestBuildSSHArgsFailsLoudlyWhenForwardFails(t *testing.T) {
	// 不设`ExitOnForwardFailure`时ssh只警告并继续: 用户得到没有隧道的shell, 签名会静默
	// 改用远端主机上的agent, 而不是Windows上的那个.
	got := BuildSSHArgs([]string{"dev@host"}, "/s", 1234)
	if !containsPair(got, "-o", "ExitOnForwardFailure=yes") {
		t.Errorf("BuildSSHArgs() = %q, want it to force ExitOnForwardFailure=yes", got)
	}
}

func TestBuildSSHArgsRespectsUserForwardFailureChoice(t *testing.T) {
	// 用户已显式设置这个选项时就沿用它, 不追加冲突值; ssh把目的地之后的参数也当选项
	// (重排), 故那里设的同样算.
	for _, userArgs := range [][]string{
		{"-o", "ExitOnForwardFailure=no", "dev@host"},
		{"-o", "ExitOnForwardFailure yes", "dev@host"},
		{"-oExitOnForwardFailure=no", "dev@host"},
		{"dev@host", "-o", "ExitOnForwardFailure=no"},
	} {
		got := BuildSSHArgs(userArgs, "/s", 1234)
		if countOccurrences(got, "ExitOnForwardFailure") > 1 {
			t.Errorf("BuildSSHArgs(%q) = %q, want the user's setting not duplicated", userArgs, got)
		}
	}
}

func TestBuildSSHArgsIgnoresForwardFailureTextThatSetsNoOption(t *testing.T) {
	// 字样出现在别处不等于用户设了这个选项 - 只有选项区里`-o`的关键字才算, ssh自己也不把
	// 别处读作选项. 误判的代价是防护整个不加, 而`-R`被远端拒绝恰好是静默的.
	for _, userArgs := range [][]string{
		// ProxyCommand的值是另一条ssh的命令行, 里面的选项到不了本连接.
		{"-o", "ProxyCommand=ssh -o ExitOnForwardFailure=yes jump", "dev@host"},
		// 远端命令的参数由远端执行: 这里正是一个会撞上字样的例子.
		{"dev@host", "grep -l ExitOnForwardFailure /etc/ssh/sshd_config"},
		// 别的选项的取值: `-i`要的是文件名.
		{"-i", "ExitOnForwardFailure", "dev@host"},
		// `--option`是`-o`的GNU式拼写, ssh自己会拒掉它, 不可能生效.
		{"--option", "ExitOnForwardFailure=yes", "dev@host"},
		// 远端命令起点之后的`-o`是远端命令的参数.
		{"dev@host", "mytool", "-o", "ExitOnForwardFailure=yes"},
	} {
		got := BuildSSHArgs(userArgs, "/s", 1234)
		if !containsPair(got, "-o", "ExitOnForwardFailure=yes") {
			t.Errorf("BuildSSHArgs(%q) = %q, want it to force ExitOnForwardFailure=yes", userArgs, got)
		}
	}

	// ssh的读法也是这样: 补上的选项落在有效配置里, 连接不会在`-R`被拒后静默继续.
	userArgs := []string{"-o", "ProxyCommand=ssh -o ExitOnForwardFailure=yes jump", "dev@host"}
	config := sshEffectiveConfig(t, BuildSSHArgs(userArgs, "/s", 1234))
	if got := oneValue(t, config, "exitonforwardfailure"); got != "yes" {
		t.Errorf("exitonforwardfailure = %q, want yes: the text inside ProxyCommand is not this connection's option", got)
	}
}

func containsPair(args []string, a, b string) bool {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == a && args[i+1] == b {
			return true
		}
	}
	return false
}

func countOccurrences(args []string, needle string) int {
	n := 0
	for _, a := range args {
		if strings.Contains(a, needle) {
			n++
		}
	}
	return n
}

// sshForwardSpec: BuildSSHArgs给出的`-R`取值; 位置不写死, 它前面还有压`ClearAllForwardings`的选项.
func sshForwardSpec(t *testing.T, args []string) string {
	t.Helper()
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-R" {
			return args[i+1]
		}
	}
	t.Fatalf("BuildSSHArgs() = %q, want a -R forward", args)
	return ""
}

func TestBuildSSHArgsWithNoExtraArgs(t *testing.T) {
	got := BuildSSHArgs(nil, "/run/user/1000/gnupg/S.gpg-agent", 29173)
	want := []string{
		"-o", "ClearAllForwardings=no",
		"-R", "/run/user/1000/gnupg/S.gpg-agent:127.0.0.1:29173",
		"-o", "ExitOnForwardFailure=yes",
	}
	if !equalStrings(got, want) {
		t.Errorf("BuildSSHArgs() = %q, want %q", got, want)
	}
}

func TestBuildSSHArgsAlwaysBindsLoopback(t *testing.T) {
	// 转发目的地由本地ssh进程回拨, 必须是relay的loopback监听, 不能是别的.
	if got := sshForwardSpec(t, BuildSSHArgs(nil, "/s", 1234)); got != "/s:127.0.0.1:1234" {
		t.Errorf("forward spec = %q, want %q", got, "/s:127.0.0.1:1234")
	}
}

func TestBuildSSHArgsDoesNotMutateInput(t *testing.T) {
	in := []string{"-p", "22"}
	BuildSSHArgs(in, "/s", 1234)
	if len(in) != 2 || in[0] != "-p" || in[1] != "22" {
		t.Errorf("input slice was mutated: %q", in)
	}
}

func TestBuildSSHArgsEscapesThePercentSign(t *testing.T) {
	// ssh会展开`-R`参数里的`%`记号: 路径里的`%h`变成远端主机名, 探针查一个路径而sshd
	// 绑另一个; 不认识的记号 (如`%Q`) 让ssh直接拒绝启动. 字面百分号要写成`%%`.
	got := BuildSSHArgs(nil, "/run/user/1000/gnupg%h/S.gpg-agent", 29173)
	want := "/run/user/1000/gnupg%%h/S.gpg-agent:127.0.0.1:29173"
	if spec := sshForwardSpec(t, got); spec != want {
		t.Errorf("forward spec = %q, want %q", spec, want)
	}
}

func TestBuildSSHArgsKeepsItsForwardWhenForwardsAreCleared(t *testing.T) {
	// 用户配置里的ClearAllForwardings yes不能清掉本次的-R; 本包的值排最前才压得住 (详见BuildSSHArgs).
	tests := []struct {
		name       string
		configFile string
		userArgs   []string
	}{
		{
			name:       "the user's config file clears forwards",
			configFile: "Host *\n  ClearAllForwardings yes\n",
			userArgs:   []string{"-p", "45731", "user@192.0.2.10"},
		},
		{
			name:     "the user's own arguments clear forwards",
			userArgs: []string{"-o", "ClearAllForwardings=yes", "user@192.0.2.10"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := BuildSSHArgs(tt.userArgs, "/run/user/1000/gnupg/S.gpg-agent", 29173)
			config := sshEffectiveConfigWith(t, tt.configFile, args)
			forwards := config["remoteforward"]
			if len(forwards) != 1 {
				t.Fatalf("remoteforward = %q, want the session's one forward: a cleared forward leaves the remote socket unbound", forwards)
			}
			if listen, _, _ := strings.Cut(forwards[0], " "); listen != "/run/user/1000/gnupg/S.gpg-agent" {
				t.Errorf("ssh would listen on %q, want the socket the probe checked", listen)
			}
			if got := oneValue(t, config, "clearallforwardings"); got != "no" {
				t.Errorf("clearallforwardings = %q, want no: yes is what drops the -R", got)
			}
		})
	}
}

func TestRemoteSocketForwardSpecSurvivesRealSSHPercentExpansion(t *testing.T) {
	// 转义有没有用要问ssh本身: `-G`打印它将建立的转发 (百分号已展开), 其中的socket必须
	// 与探针检查的一致. 运行失败或该ssh不支持`-G`时跳过而非失败: 答案只关乎测试机的ssh.
	if runtime.GOOS == "windows" {
		t.Skip("ssh -G is asked for on the test host")
	}
	sshBin, err := exec.LookPath("ssh")
	if err != nil {
		t.Skipf("no ssh on PATH to ask what -R means: %v", err)
	}
	const path = "/run/user/1000/gnupg%h/S.gpg-agent"
	spec := sshForwardSpec(t, BuildSSHArgs(nil, path, 29173))
	// `-F /dev/null`把测试机自己的配置挡在答案之外.
	out, err := exec.Command(sshBin, "-F", "/dev/null", "-G", "-R", spec, "example.invalid").Output()
	if err != nil {
		t.Skipf("ssh could not report what -R %s would set up: %v", spec, err)
	}
	listen := ""
	for _, line := range strings.Split(string(out), "\n") {
		rest, ok := strings.CutPrefix(line, "remoteforward ")
		if !ok {
			continue
		}
		listen, _, _ = strings.Cut(rest, " ")
		break
	}
	if listen == "" {
		t.Skipf("ssh -G did not report a remote forward for %q:\n%s", spec, out)
	}
	if listen != path {
		t.Errorf("ssh would listen on %q, want %q: the probe checks one and sshd binds the other", listen, path)
	}
}

func TestSplitSSHArgsLeavesSSHFlagsAlone(t *testing.T) {
	// `-N`, `-p`, `-i`, `-o`是ssh自己的flag: 目的地之后和本程序不认识的参数必须原样到达ssh.
	tests := []struct {
		name        string
		in          []string
		wantOwn     []string
		wantThrough []string
	}{
		{
			name:        "ssh flags pass through",
			in:          []string{"-N", "-p", "22", "-i", "key", "dev@host"},
			wantOwn:     nil,
			wantThrough: []string{"-N", "-p", "22", "-i", "key", "dev@host"},
		},
		{
			name:        "own flags are consumed",
			in:          []string{"--port", "1234", "--remote-socket", "/s", "-N", "dev@host"},
			wantOwn:     []string{"--port", "1234", "--remote-socket", "/s"},
			wantThrough: []string{"-N", "dev@host"},
		},
		{
			name:        "idle is consumed, never passed to ssh",
			in:          []string{"--idle", "5m", "dev@host"},
			wantOwn:     []string{"--idle", "5m"},
			wantThrough: []string{"dev@host"},
		},
		{
			name:        "idle with an attached value is consumed too",
			in:          []string{"--idle=5m", "dev@host"},
			wantOwn:     []string{"--idle=5m"},
			wantThrough: []string{"dev@host"},
		},
		{
			name:        "single dash form works too",
			in:          []string{"-port", "1234", "dev@host"},
			wantOwn:     []string{"-port", "1234"},
			wantThrough: []string{"dev@host"},
		},
		{
			name:        "equals form works",
			in:          []string{"--port=1234", "dev@host"},
			wantOwn:     []string{"--port=1234"},
			wantThrough: []string{"dev@host"},
		},
		{
			// ssh把目的地之后的参数照样按选项读 (`ssh host -p 2222`合法), 故那里仍算选项区.
			name:        "own flag after destination still consumed",
			in:          []string{"dev@host", "--port", "1234", "-N"},
			wantOwn:     []string{"--port", "1234"},
			wantThrough: []string{"dev@host", "-N"},
		},
		{
			name:        "everything after -- goes to ssh",
			in:          []string{"--", "-N", "dev@host"},
			wantOwn:     nil,
			wantThrough: []string{"-N", "dev@host"},
		},
		{
			name:        "-- also keeps own-looking flags out of this program's hands",
			in:          []string{"--", "host", "--port", "1"},
			wantOwn:     nil,
			wantThrough: []string{"host", "--port", "1"},
		},
		{
			// 命令起点之后的`--port`属于远端命令, 消费它等于改用户的命令.
			name:        "own-looking flags in the remote command reach ssh",
			in:          []string{"--socket-file", "/tmp/f.sock", "--skip-remote-check", "example.invalid", "mytool", "--port", "5555"},
			wantOwn:     []string{"--socket-file", "/tmp/f.sock", "--skip-remote-check"},
			wantThrough: []string{"example.invalid", "mytool", "--port", "5555"},
		},
		{
			name:        "the remote command's own --socket-file reaches ssh",
			in:          []string{"example.invalid", "mytool", "--socket-file", "/tmp/other.sock"},
			wantOwn:     nil,
			wantThrough: []string{"example.invalid", "mytool", "--socket-file", "/tmp/other.sock"},
		},
		{
			// 目的地之后的选项区到远端命令起点为止: `cmd`起命令, 它前面的gaf选项仍归本程序.
			name:        "own flags between destination and command are still consumed",
			in:          []string{"dev@host", "--socket-file", "/x", "-p", "2222", "cmd"},
			wantOwn:     []string{"--socket-file", "/x"},
			wantThrough: []string{"dev@host", "-p", "2222", "cmd"},
		},
		{
			// `-o`的取值不是目的地: 认错了, 它后面那个gaf选项就会漏到ssh那里.
			name:        "an option's value is not the destination",
			in:          []string{"-o", "ProxyCommand=ssh -o X=y jump", "host", "--port", "1234", "cmd"},
			wantOwn:     []string{"--port", "1234"},
			wantThrough: []string{"-o", "ProxyCommand=ssh -o X=y jump", "host", "cmd"},
		},
		{
			name:        "the value of a separate option is not the command start",
			in:          []string{"-B", "eth0", "host", "--port", "1", "cmd"},
			wantOwn:     []string{"--port", "1"},
			wantThrough: []string{"-B", "eth0", "host", "cmd"},
		},
		{
			name:        "a value attached in a cluster is not the destination",
			in:          []string{"-lp22", "host", "--port", "1"},
			wantOwn:     []string{"--port", "1"},
			wantThrough: []string{"-lp22", "host"},
		},
		{
			// 目的地之后的第一个非选项参数起就是远端命令: `echo`与它后面的`-p 22`都是它的参数.
			name:        "the command's own -p is not read as an ssh option",
			in:          []string{"host", "echo", "-p", "22"},
			wantOwn:     nil,
			wantThrough: []string{"host", "echo", "-p", "22"},
		},
		{
			name:        "own-looking flags after the command start reach ssh",
			in:          []string{"host", "echo", "--port", "1"},
			wantOwn:     nil,
			wantThrough: []string{"host", "echo", "--port", "1"},
		},
		{
			name:        "an attached own value is consumed even with a remote command",
			in:          []string{"--socket-file=/x", "host", "--skip-remote-check", "cmd"},
			wantOwn:     []string{"--socket-file=/x", "--skip-remote-check"},
			wantThrough: []string{"host", "cmd"},
		},
		{
			name:        "everything after -- goes to ssh even past the destination",
			in:          []string{"host", "--", "--port", "1"},
			wantOwn:     nil,
			wantThrough: []string{"host", "--port", "1"},
		},
		{
			name:        "no args",
			in:          nil,
			wantOwn:     nil,
			wantThrough: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			own, through := SplitSSHArgs(tt.in)
			if !equalStrings(own, tt.wantOwn) {
				t.Errorf("own = %q, want %q", own, tt.wantOwn)
			}
			if !equalStrings(through, tt.wantThrough) {
				t.Errorf("through = %q, want %q", through, tt.wantThrough)
			}
		})
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestDefaultSocketFileUsesLocalAppDataOnWindows(t *testing.T) {
	got := DefaultSocketFile(`C:\Users\me\AppData\Local`, `C:\Users\me`)
	want := filepath.Join(`C:\Users\me\AppData\Local`, "gnupg", "S.gpg-agent.extra")
	if got != want {
		t.Errorf("DefaultSocketFile() = %q, want %q", got, want)
	}
}

func TestDefaultSocketFileExtraByDefault(t *testing.T) {
	// 额外的agent socket是GnuPG给远端转发文档化的受限接口: 能签名, 不能管理密钥或访问口令.
	got := DefaultSocketFile(`C:\lad`, `C:\Users\me`)
	if filepath.Base(got) != "S.gpg-agent.extra" {
		t.Errorf("DefaultSocketFile() = %q, want the .extra socket", got)
	}
}

func TestValidatePort(t *testing.T) {
	for _, p := range []int{1, 1024, 29173, 65535} {
		if err := ValidatePort(p); err != nil {
			t.Errorf("ValidatePort(%d) error = %v, want nil", p, err)
		}
	}
	for _, p := range []int{0, -1, 65536, 100000} {
		if err := ValidatePort(p); err == nil {
			t.Errorf("ValidatePort(%d) error = nil, want rejection", p)
		}
	}
}

func TestValidateRemoteSocket(t *testing.T) {
	ok := []string{
		"/run/user/1000/gnupg/S.gpg-agent",
		"/home/me/.gnupg-forwarded/S.gpg-agent",
		"relative/path/S.gpg-agent",
		// 空格和单引号在Unix路径里合法, 探针会为远端shell引用路径, 拒绝它们会错杀能用的路径.
		"/run/user/1000/gnupg dir/S.gpg-agent",
		"/run/user/1000/it's/S.gpg-agent",
		// 非ASCII名字是普通Unix路径 (用转义写以保持本文件ASCII); 校验的是会不会破坏远端
		// 命令, 而不是locale允许什么.
		"/run/user/1000/gnupg-\xe4\xbb\xa3\xe7\x90\x86/S.gpg-agent",
	}
	for _, p := range ok {
		if err := ValidateRemoteSocket(p); err != nil {
			t.Errorf("ValidateRemoteSocket(%q) error = %v, want nil", p, err)
		}
	}

	// 冒号会被ssh当作地址分隔符, 静默转发到非预期位置.
	if err := ValidateRemoteSocket("/tmp/a:b"); err == nil {
		t.Error("ValidateRemoteSocket() error = nil, want rejection of a colon")
	}
	if err := ValidateRemoteSocket(""); err == nil {
		t.Error("ValidateRemoteSocket() error = nil, want rejection of an empty path")
	}

	// 控制字符. 换行最要命: 探针是交给远端登录shell的单行命令, `csh`/`tcsh`拒绝跨行的
	// 引号词, 于是探针什么都不跑, 所有检查都读成`could not be checked`.
	// 其余字符在路径里也没用, 还会让路径对不上远端列出的地址.
	rejected := []struct {
		name string
		path string
	}{
		{"newline", "/run/user/1000/gnupg\n/S.gpg-agent"},
		{"carriage return", "/run/user/1000/gnupg\r/S.gpg-agent"},
		{"tab", "/run/user/1000/gnupg\t/S.gpg-agent"},
		{"DEL", "/run/user/1000/gnupg\x7f/S.gpg-agent"},
	}
	for _, tc := range rejected {
		if err := ValidateRemoteSocket(tc.path); err == nil {
			t.Errorf("ValidateRemoteSocket(%q) error = nil, want rejection of a %s", tc.path, tc.name)
		}
	}
	// 报错必须说出原因, 不只说字符非法: 原因才让用户明白这路径无论怎么引用都不行.
	if err := ValidateRemoteSocket("/tmp/a\nb"); err == nil || !strings.Contains(err.Error(), "single-line") {
		t.Errorf("ValidateRemoteSocket() error = %v, want it to explain the single-line remote command", err)
	}

	// `sockaddr_un`的`sun_path`含结尾符上限108字节: 路径107字节放得下, 108不行.
	fits := "/" + strings.Repeat("a", 106)
	if err := ValidateRemoteSocket(fits); err != nil {
		t.Errorf("ValidateRemoteSocket(%d-byte path) error = %v, want nil", len(fits), err)
	}
	if err := ValidateRemoteSocket(fits + "a"); err == nil {
		t.Error("ValidateRemoteSocket() error = nil, want rejection of an over-long path")
	}
}

func TestParsePort(t *testing.T) {
	if p, err := ParsePort("29173"); err != nil || p != 29173 {
		t.Errorf("ParsePort(\"29173\") = (%d, %v), want (29173, nil)", p, err)
	}
	for _, s := range []string{"", "abc", "0", "-5", "65536", "12.5"} {
		if _, err := ParsePort(s); err == nil {
			t.Errorf("ParsePort(%q) error = nil, want rejection", s)
		}
	}
}
