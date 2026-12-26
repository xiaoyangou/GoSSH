package service

import (
	"bufio"
	"os"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func (a *App) Metrics() map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	ssh := a.SSH.Stats()
	ssh["active_tunnels"] = 0
	for _, t := range a.SSH.Tunnels() {
		if t.State != "stopped" {
			ssh["active_tunnels"]++
		}
	}
	ssh["active_transfers"] = 0
	for _, t := range a.Transfers.List("", true) {
		switch t.State {
		case "succeeded", "cancelled", "expired", "failed":
		default:
			ssh["active_transfers"]++
		}
	}
	out := map[string]any{"control": map[string]int{"requests": len(a.requestSlots), "request_limit": cap(a.requestSlots), "queued": len(a.requestQueue), "queue_limit": cap(a.requestQueue), "blocking_waits": len(a.longWaiters), "wait_limit": cap(a.longWaiters)}, "timestamp": time.Now().UTC(), "pid": os.Getpid(), "go_version": runtime.Version(), "goroutines": runtime.NumGoroutine(), "go_heap_alloc_bytes": ms.HeapAlloc, "go_heap_sys_bytes": ms.HeapSys, "go_sys_bytes": ms.Sys, "ssh": ssh, "version": Version}
	if f, e := os.Open("/proc/self/smaps_rollup"); e == nil {
		s := bufio.NewScanner(f)
		for s.Scan() {
			p := strings.Fields(s.Text())
			if len(p) < 2 {
				continue
			}
			n, e := strconv.ParseInt(p[1], 10, 64)
			if e != nil {
				continue
			}
			switch p[0] {
			case "Rss:":
				out["rss_bytes"] = n * 1024
			case "Pss:":
				out["pss_bytes"] = n * 1024
			case "Anonymous:":
				out["anonymous_bytes"] = n * 1024
			case "Private_Clean:":
				out["private_clean_bytes"] = n * 1024
			case "Private_Dirty:":
				out["private_dirty_bytes"] = n * 1024
			case "Shared_Clean:":
				out["shared_clean_bytes"] = n * 1024
			}
		}
		f.Close()
	}
	if f, e := os.Open("/proc/self/fd"); e == nil {
		files, _ := f.Readdirnames(-1)
		out["fds"] = len(files)
		f.Close()
	}
	var ru syscall.Rusage
	if syscall.Getrusage(syscall.RUSAGE_SELF, &ru) == nil {
		out["cpu_user_seconds"] = float64(ru.Utime.Sec) + float64(ru.Utime.Usec)/1e6
		out["cpu_system_seconds"] = float64(ru.Stime.Sec) + float64(ru.Stime.Usec)/1e6
		out["rss_process_lifetime_peak_bytes"] = ru.Maxrss * 1024
	}
	for _, name := range []string{"memory.current", "memory.peak"} {
		if b, e := os.ReadFile("/sys/fs/cgroup/" + name); e == nil {
			n, _ := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64)
			out["cgroup_"+strings.ReplaceAll(name, ".", "_")] = n
		}
	}
	out["cgroup_scope"] = "container cgroup, may include test clients and build tools; not attributed solely to this process"
	return out
}
