// Package testssh provides loopback-only SSH/SFTP targets for reproducible tests.
// It is never imported by the production server. Commands run as the test user
// in a temporary working directory, not in an operating-system sandbox.
package testssh

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

type Options struct {
	Root, Listen, Password, OTP string
	KeyboardInteractive         bool
	AuthorizedKeys              []ssh.PublicKey
	StallSFTP                   bool
}
type Server struct {
	Root        string     `json:"root"`
	Address     string     `json:"address"`
	Port        int        `json:"port"`
	Username    string     `json:"username"`
	Password    string     `json:"password"`
	PrivateKey  string     `json:"private_key"`
	Fingerprint string     `json:"fingerprint"`
	HostKey     ssh.Signer `json:"-"`
	listener    net.Listener
	mu          sync.Mutex
	connections map[*ssh.ServerConn]struct{}
	forwards    map[string]net.Listener
	stop        context.CancelFunc
	stallSFTP   bool
	wg          sync.WaitGroup
}

func Start(opt Options) (*Server, error) {
	if opt.Root == "" {
		return nil, errors.New("test root required")
	}
	if err := os.MkdirAll(opt.Root, 0700); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(opt.Root)
	if err != nil {
		return nil, err
	}
	if opt.Listen == "" {
		opt.Listen = "127.0.0.1:0"
	}
	addr, _, err := net.SplitHostPort(opt.Listen)
	if err != nil || !net.ParseIP(addr).IsLoopback() {
		return nil, errors.New("test SSH listener must be a loopback IP")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	host, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, err
	}
	keyblock, err := ssh.MarshalPrivateKey(priv, "ephemeral GoSSH test key")
	if err != nil {
		return nil, err
	}
	if opt.Password == "" {
		b := make([]byte, 24)
		_, err = rand.Read(b)
		if err != nil {
			return nil, err
		}
		opt.Password = hex.EncodeToString(b)
	}
	config := &ssh.ServerConfig{ServerVersion: "SSH-2.0-GoSSH-Loopback-Test", MaxAuthTries: 6}
	config.AddHostKey(host)
	config.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		p, _ := ssh.NewPublicKey(pub)
		allowed := string(key.Marshal()) == string(p.Marshal())
		for _, candidate := range opt.AuthorizedKeys {
			if string(candidate.Marshal()) == string(key.Marshal()) {
				allowed = true
			}
		}
		if meta.User() == "test" && allowed {
			return nil, nil
		}
		return nil, errors.New("public key denied")
	}
	if opt.KeyboardInteractive {
		config.KeyboardInteractiveCallback = func(meta ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, e := challenge("GoSSH test", "Temporary OTP", []string{"One-time code:"}, []bool{false})
			if e == nil && len(answers) == 1 && answers[0] == opt.OTP && meta.User() == "test" {
				return nil, nil
			}
			return nil, errors.New("OTP denied")
		}
	} else {
		config.PasswordCallback = func(meta ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if meta.User() == "test" && string(pass) == opt.Password {
				return nil, nil
			}
			return nil, errors.New("password denied")
		}
	}
	listener, err := net.Listen("tcp", opt.Listen)
	if err != nil {
		return nil, err
	}
	a := listener.Addr().(*net.TCPAddr)
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{Root: abs, Address: a.IP.String(), Port: a.Port, Username: "test", Password: opt.Password, PrivateKey: string(pem.EncodeToMemory(keyblock)), Fingerprint: ssh.FingerprintSHA256(host.PublicKey()), HostKey: host, listener: listener, connections: make(map[*ssh.ServerConn]struct{}), forwards: make(map[string]net.Listener), stop: cancel, stallSFTP: opt.StallSFTP}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			conn, e := listener.Accept()
			if e != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				server, channels, requests, e := ssh.NewServerConn(conn, config)
				if e != nil {
					conn.Close()
					return
				}
				s.mu.Lock()
				s.connections[server] = struct{}{}
				s.mu.Unlock()
				defer func() { server.Close(); s.mu.Lock(); delete(s.connections, server); s.mu.Unlock() }()
				s.wg.Add(1)
				go func() { defer s.wg.Done(); s.globalRequests(ctx, server, requests) }()
				for ch := range channels {
					switch ch.ChannelType() {
					case "session":
						channel, reqs, e := ch.Accept()
						if e == nil {
							s.wg.Add(1)
							go func() { defer s.wg.Done(); s.session(ctx, channel, reqs) }()
						}
					case "direct-tcpip":
						s.wg.Add(1)
						go func() { defer s.wg.Done(); s.direct(ctx, ch) }()
					default:
						_ = ch.Reject(ssh.UnknownChannelType, "unsupported test channel")
					}
				}
			}()
		}
	}()
	return s, nil
}
func (s *Server) Close() error {
	s.stop()
	_ = s.listener.Close()
	s.mu.Lock()
	for c := range s.connections {
		_ = c.Close()
	}
	for _, l := range s.forwards {
		_ = l.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return nil
}
func (s *Server) DisconnectAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.connections {
		_ = c.Close()
	}
}
func (s *Server) globalRequests(ctx context.Context, c *ssh.ServerConn, requests <-chan *ssh.Request) {
	for r := range requests {
		switch r.Type {
		case "keepalive@openssh.com":
			_ = r.Reply(true, nil)
		case "tcpip-forward":
			var arg struct {
				Address string
				Port    uint32
			}
			if ssh.Unmarshal(r.Payload, &arg) != nil || !loopback(arg.Address) {
				_ = r.Reply(false, nil)
				continue
			}
			l, e := net.Listen("tcp", net.JoinHostPort(arg.Address, fmt.Sprint(arg.Port)))
			if e != nil {
				_ = r.Reply(false, nil)
				continue
			}
			port := uint32(l.Addr().(*net.TCPAddr).Port)
			key := net.JoinHostPort(arg.Address, fmt.Sprint(port))
			s.mu.Lock()
			s.forwards[key] = l
			s.mu.Unlock()
			var result []byte
			if arg.Port == 0 {
				result = ssh.Marshal(struct{ Port uint32 }{port})
			}
			_ = r.Reply(true, result)
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				defer l.Close()
				defer func() { s.mu.Lock(); delete(s.forwards, key); s.mu.Unlock() }()
				for {
					in, e := l.Accept()
					if e != nil {
						return
					}
					remote := in.RemoteAddr().(*net.TCPAddr)
					payload := ssh.Marshal(struct {
						Address    string
						Port       uint32
						Origin     string
						OriginPort uint32
					}{arg.Address, port, remote.IP.String(), uint32(remote.Port)})
					out, reqs, e := c.OpenChannel("forwarded-tcpip", payload)
					if e != nil {
						in.Close()
						continue
					}
					go ssh.DiscardRequests(reqs)
					go func() {
						defer in.Close()
						defer out.Close()
						done := make(chan struct{}, 1)
						go func() { _, _ = io.Copy(out, in); out.CloseWrite(); done <- struct{}{} }()
						_, _ = io.Copy(in, out)
						in.Close()
						<-done
					}()
				}
			}()
		case "cancel-tcpip-forward":
			var arg struct {
				Address string
				Port    uint32
			}
			_ = ssh.Unmarshal(r.Payload, &arg)
			key := net.JoinHostPort(arg.Address, fmt.Sprint(arg.Port))
			s.mu.Lock()
			l := s.forwards[key]
			delete(s.forwards, key)
			s.mu.Unlock()
			if l != nil {
				_ = l.Close()
			}
			_ = r.Reply(l != nil, nil)
		default:
			_ = r.Reply(false, nil)
		}
	}
}
func loopback(host string) bool {
	return host == "localhost" || net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()
}
func (s *Server) direct(ctx context.Context, ch ssh.NewChannel) {
	var arg struct {
		Host       string
		Port       uint32
		Origin     string
		OriginPort uint32
	}
	if ssh.Unmarshal(ch.ExtraData(), &arg) != nil || !loopback(arg.Host) || arg.Port > 65535 {
		_ = ch.Reject(ssh.Prohibited, "test forwarding restricted to loopback")
		return
	}
	d := net.Dialer{}
	out, e := d.DialContext(ctx, "tcp", net.JoinHostPort(arg.Host, fmt.Sprint(arg.Port)))
	if e != nil {
		_ = ch.Reject(ssh.ConnectionFailed, "connect failed")
		return
	}
	defer out.Close()
	in, reqs, e := ch.Accept()
	if e != nil {
		return
	}
	defer in.Close()
	go ssh.DiscardRequests(reqs)
	done := make(chan struct{}, 1)
	go func() { _, _ = io.Copy(out, in); out.Close(); done <- struct{}{} }()
	_, _ = io.Copy(in, out)
	in.Close()
	<-done
}
func (s *Server) session(ctx context.Context, ch ssh.Channel, requests <-chan *ssh.Request) {
	defer ch.Close()
	var cmd *exec.Cmd
	var ptmx *os.File
	var ptyWanted bool
	var cols, rows uint32 = 100, 30
	env := []string{}
	done := make(chan error, 1)
	started := false
	for {
		select {
		case <-ctx.Done():
			if cmd != nil && cmd.Process != nil {
				_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			}
			if ptmx != nil {
				ptmx.Close()
			}
			return
		case err := <-done:
			code := uint32(0)
			if err != nil {
				code = 1
				var ex *exec.ExitError
				if errors.As(err, &ex) {
					if ex.ExitCode() < 0 {
						code = 137
					} else {
						code = uint32(ex.ExitCode())
					}
				}
			}
			_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{code}))
			if ptmx != nil {
				ptmx.Close()
			}
			return
		case r, ok := <-requests:
			if !ok {
				if cmd != nil && cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGHUP)
				}
				if ptmx != nil {
					ptmx.Close()
				}
				return
			}
			switch r.Type {
			case "pty-req":
				var p struct {
					Term                      string
					Cols, Rows, Width, Height uint32
					Modes                     string
				}
				if started || ssh.Unmarshal(r.Payload, &p) != nil {
					_ = r.Reply(false, nil)
					continue
				}
				ptyWanted = true
				cols, rows = p.Cols, p.Rows
				_ = r.Reply(true, nil)
			case "window-change":
				var size struct{ Cols, Rows, Width, Height uint32 }
				if ssh.Unmarshal(r.Payload, &size) == nil {
					cols, rows = size.Cols, size.Rows
					if ptmx != nil {
						_ = resizePTY(ptmx, uint16(cols), uint16(rows))
					}
				}
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case "env":
				var v struct{ Name, Value string }
				if ssh.Unmarshal(r.Payload, &v) == nil {
					env = append(env, v.Name+"="+v.Value)
					_ = r.Reply(true, nil)
				} else {
					_ = r.Reply(false, nil)
				}
			case "subsystem":
				var name struct{ Name string }
				if started || ssh.Unmarshal(r.Payload, &name) != nil || name.Name != "sftp" {
					_ = r.Reply(false, nil)
					continue
				}
				started = true
				_ = r.Reply(true, nil)
				if s.stallSFTP {
					_, _ = io.Copy(io.Discard, ch)
					return
				}
				server, e := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(s.Root))
				if e != nil {
					return
				}
				_ = server.Serve()
				_ = server.Close()
				return
			case "shell", "exec":
				if started {
					_ = r.Reply(false, nil)
					continue
				}
				started = true
				if r.Type == "shell" {
					cmd = exec.Command("/bin/sh", "-i")
				} else {
					var command struct{ Command string }
					if ssh.Unmarshal(r.Payload, &command) != nil {
						_ = r.Reply(false, nil)
						return
					}
					cmd = exec.Command("/bin/sh", "-c", command.Command)
				}
				cmd.Dir = s.Root
				cmd.Env = append(os.Environ(), "TERM=xterm-256color", "HOME="+s.Root, "PS1=test$ ")
				cmd.Env = append(cmd.Env, env...)
				var slave *os.File
				var e error
				if ptyWanted {
					ptmx, slave, e = openPTY(uint16(cols), uint16(rows))
					if e != nil {
						_ = r.Reply(false, nil)
						return
					}
					cmd.Stdin = slave
					cmd.Stdout = slave
					cmd.Stderr = slave
					cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
				} else {
					cmd.Stdin = ch
					cmd.Stdout = ch
					cmd.Stderr = ch.Stderr()
					cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
				}
				if e = cmd.Start(); e != nil {
					if slave != nil {
						slave.Close()
					}
					if ptmx != nil {
						ptmx.Close()
					}
					_ = r.Reply(false, nil)
					return
				}
				if slave != nil {
					slave.Close()
				}
				_ = r.Reply(true, nil)
				var readDone chan struct{}
				if ptmx != nil {
					readDone = make(chan struct{})
					go func() { _, _ = io.Copy(ptmx, ch) }()
					go func() { _, _ = io.Copy(ch, ptmx); close(readDone) }()
				}
				go func() {
					e := cmd.Wait()
					if readDone != nil {
						<-readDone
					}
					done <- e
				}()
			case "signal":
				var sig struct{ Name string }
				_ = ssh.Unmarshal(r.Payload, &sig)
				n := syscall.SIGTERM
				switch sig.Name {
				case "KILL":
					n = syscall.SIGKILL
				case "INT":
					n = syscall.SIGINT
				case "HUP":
					n = syscall.SIGHUP
				}
				if cmd != nil && cmd.Process != nil {
					_ = syscall.Kill(-cmd.Process.Pid, n)
					_ = r.Reply(true, nil)
				} else {
					_ = r.Reply(false, nil)
				}
			default:
				_ = r.Reply(false, nil)
			}
		}
	}
}
func (s *Server) Endpoint() string { return net.JoinHostPort(s.Address, strconv.Itoa(s.Port)) }
