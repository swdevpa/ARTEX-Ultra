package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	taskID := strings.TrimSpace(os.Getenv("ARTEX_TASK_ID"))
	domains := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_DOMAINS"))
	cidrs := sandbox.ParseCSV(os.Getenv("ARTEX_SCOPE_CIDRS"))
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)
	logPath := strings.TrimSpace(os.Getenv("ARTEX_EGRESS_LOG_PATH"))
	if logPath == "" && taskID != "" {
		logPath = fmt.Sprintf("/app/data/tasks/%s/egress.jsonl", taskID)
	}

	logger := sandbox.NewEgressLogger(taskID, logPath, os.Stdout)
	defer logger.Close()

	policy, err := sandbox.NewEgressPolicy(taskID, domains, cidrs, logger)
	if err != nil {
		log.Fatalf("[egress-proxy] invalid scope policy: %v", err)
	}
	// Ranges no scope may open, set by both backends (loopback, link-local,
	// metadata; cluster ranges, or the Docker networks and bridge gateways).
	for _, c := range sandbox.ParseCSV(os.Getenv("ARTEX_NEVER_CIDRS")) {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_NEVER_CIDRS entry %q: %v", c, err)
		}
		policy.Never = append(policy.Never, pfx.Masked())
	}
	if adbEndpoints, dropped := sandbox.ParseADBAllowEndpoints(os.Getenv(sandbox.EnvADBAllowEndpoints)); len(adbEndpoints) > 0 || len(dropped) > 0 {
		if len(dropped) > 0 {
			log.Printf("[egress-proxy] ignoring invalid %s entries: %s", sandbox.EnvADBAllowEndpoints, strings.Join(dropped, ","))
		}
		policy.ADBEndpoints = adbEndpoints
	}
	if serial := strings.TrimSpace(os.Getenv(sandbox.EnvADBSerial)); serial != "" {
		if !sandbox.ValidADBSerial(serial) {
			log.Fatalf("[egress-proxy] invalid %s %q: expected one device serial", sandbox.EnvADBSerial, serial)
		}
		policy.ADBSerial = serial
	} else if len(policy.ADBEndpoints) > 0 {
		log.Printf("[egress-proxy] %s is not set; ADB protocol streams on configured endpoints will be refused", sandbox.EnvADBSerial)
	}
	var deny []sandbox.DenyRule
	if raw := strings.TrimSpace(os.Getenv("ARTEX_DENY_RULES")); raw != "" {
		if err := json.Unmarshal([]byte(raw), &deny); err != nil {
			log.Fatalf("[egress-proxy] invalid ARTEX_DENY_RULES: %v", err)
		}
	}
	if err := policy.SetDeny(deny); err != nil {
		log.Fatalf("[egress-proxy] invalid deny policy: %v", err)
	}
	proxy := sandbox.NewEgressProxy(policy)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Traffic capture: the HTTP proxy hands allowed requests to the recording
	// proxy, which sends them back through the direct leg. The direct leg is
	// the same policy without the chain (sandbox.CaptureChain).
	strict := strings.TrimSpace(os.Getenv(sandbox.EnvProgramStrict)) == "1"
	if strict && strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)) == "" {
		log.Fatalf("[egress-proxy] %s is set without traffic capture; refusing to start", sandbox.EnvProgramStrict)
	}
	if upstream := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureUpstream)); upstream != "" {
		directPort := envInt("ARTEX_CAPTURE_DIRECT_PORT", sandbox.DefaultCaptureDirectPort)
		// The recording proxy opens the chain only for its capture token:
		// without one every allowed request would be refused there.
		token := strings.TrimSpace(os.Getenv(sandbox.EnvCaptureToken))
		if token == "" {
			log.Fatalf("[egress-proxy] %s is set without %s", sandbox.EnvCaptureUpstream, sandbox.EnvCaptureToken)
		}
		proxy.Capture = &sandbox.CaptureChain{Upstream: upstream, DirectPort: directPort, Token: token, TaskID: taskID}
		if strict {
			// Programme mode: SOCKS5 connections take a slot of the shared
			// programme rate, and HTTP/TLS over SOCKS5 goes through the
			// recording proxy like any other HTTP request.
			if h, _, err := net.SplitHostPort(upstream); err == nil {
				proxy.Capture.PaceAddr = net.JoinHostPort(h, strconv.Itoa(envInt("ARTEX_CAPTURE_PACE_PORT", sandbox.DefaultCapturePacePort)))
			}
			proxy.ProgramSOCKS = true
		}
		direct := sandbox.NewEgressProxy(policy)
		direct.LogPrefix = "capture-"
		directAddr := fmt.Sprintf(":%d", directPort)
		if strict {
			// The worker reaches this container on the task network. In strict
			// mode the direct leg listens only on the address this container
			// has toward the recording proxy, so the worker cannot use it to
			// skip the recording proxy and its programme rules.
			ip, err := localAddrToward(upstream)
			if err != nil {
				log.Fatalf("[egress-proxy] strict mode: cannot find the capture network address: %v", err)
			}
			directAddr = net.JoinHostPort(ip, strconv.Itoa(directPort))
		}
		go func() {
			if err := direct.ListenAndServe(ctx, directAddr, ""); err != nil {
				log.Fatalf("[egress-proxy] capture direct leg failed: %v", err)
			}
		}()
		log.Printf("[egress-proxy] task=%s traffic capture via %s, direct leg %s", taskID, upstream, directAddr)
	}

	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	if strict {
		log.Printf("[egress-proxy] task=%s strict programme mode: direct leg on the capture network only", taskID)
	}
	if strings.TrimSpace(os.Getenv(sandbox.EnvProgramNoSOCKS)) == "1" {
		// The programme profile turned SOCKS5 off (socks: false).
		socksAddr = ""
		log.Printf("[egress-proxy] task=%s SOCKS5 off by programme profile", taskID)
	}
	log.Printf("[egress-proxy] task=%s http=%s socks5=%s domains=%d cidrs=%d never=%d deny=%d adb=%d adb_serial=%t", taskID, httpAddr, socksAddr, len(domains), len(cidrs), len(policy.Never), len(deny), len(policy.ADBEndpoints), policy.ADBSerial != "")
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-proxy] failed: %v", err)
	}
}

// localAddrToward returns the local IP this container uses to reach addr
// (host:port). A UDP "dial" sends nothing; it only picks the route.
func localAddrToward(addr string) (string, error) {
	var lastErr error
	for i := 0; i < 20; i++ {
		c, err := net.Dial("udp", addr)
		if err == nil {
			ip := c.LocalAddr().(*net.UDPAddr).IP.String()
			c.Close()
			return ip, nil
		}
		lastErr = err
		time.Sleep(250 * time.Millisecond)
	}
	return "", lastErr
}
