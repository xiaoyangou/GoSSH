// test-ssh is an isolated loopback integration target, not a production daemon.
package main

import (
	"cloudssh/internal/testssh"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	root := flag.String("root", "", "temporary working directory (required)")
	listen := flag.String("listen", "127.0.0.1:0", "loopback listen address")
	otp := flag.String("otp", "", "enable keyboard-interactive with this temporary OTP")
	flag.Parse()
	s, e := testssh.Start(testssh.Options{Root: *root, Listen: *listen, OTP: *otp, KeyboardInteractive: *otp != ""})
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
	defer s.Close()
	_ = json.NewEncoder(os.Stdout).Encode(s)
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}
