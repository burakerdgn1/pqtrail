package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Pinned Ryuk image. testcontainers-go v0.45.0 ignores
// TESTCONTAINERS_RYUK_CONTAINER_IMAGE and would otherwise start
// testcontainers/ryuk:0.14.0 with no digest.
const ryukImage = "testcontainers/ryuk:0.14.0@sha256:7c1a8a9a47c780ed0f983770a662f80deb115d95cce3e2daa3d12115b8cd28f0"

// Label strings lookupContainer filters on (core.LabelSessionID, LabelReaper, LabelRyuk).
const (
	labelBase      = "org.testcontainers"
	labelLang      = "org.testcontainers.lang"
	labelVersion   = "org.testcontainers.version"
	labelSessionID = "org.testcontainers.sessionId"
	labelReaper    = "org.testcontainers.reaper"
	labelRyuk      = "org.testcontainers.ryuk"
)

var (
	testSessionID  string
	realDockerHost string
	ryukOnce       sync.Once
	ryukErr        error
	ryukMu         sync.Mutex
	stopProxy      func()
)

func TestMain(m *testing.M) {
	code := m.Run()
	stopPinnedRyuk()
	if stopProxy != nil {
		stopProxy()
	}
	os.Exit(code)
}

// startPinnedRyukOnce sets the session id, points the Docker client at the
// list proxy, and starts the digest-pinned reaper. postgres.Run then reuses
// that container instead of pulling an unpinned image. Ryuk exits after its
// last client disconnects, so a later call starts the same pinned container
// again when the name is gone.
func startPinnedRyukOnce() error {
	ryukOnce.Do(func() {
		// An inherited disable would skip the reaper this process just started.
		if err := os.Unsetenv("TESTCONTAINERS_RYUK_DISABLED"); err != nil {
			ryukErr = err
			return
		}
		id, err := newTestSessionID()
		if err != nil {
			ryukErr = err
			return
		}
		testSessionID = id
		if err := os.Setenv("TESTCONTAINERS_SESSION_ID", testSessionID); err != nil {
			ryukErr = err
			return
		}
		stopProxy, err = startDockerListProxy()
		if err != nil {
			ryukErr = err
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		ryukErr = startPinnedRyuk(ctx)
	})
	if ryukErr != nil {
		return ryukErr
	}
	ryukMu.Lock()
	defer ryukMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	ids, err := docker(ctx, "ps", "-q", "--filter", "name="+reaperContainerName())
	if err != nil {
		return err
	}
	if strings.TrimSpace(ids) == "" {
		return startPinnedRyuk(ctx)
	}
	return nil
}

func newTestSessionID() (string, error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	// 64 hex characters: reaper_<id> matches validateSessionID (length and [A-Za-z0-9_.-]).
	return hex.EncodeToString(buf[:]), nil
}

func reaperContainerName() string {
	return "reaper_" + testSessionID
}

// startDockerListProxy sends this process's Docker client through a local socket.
//
// v0.45.0 ContainerFromType calls connectReaper on a container found by lookupContainer.
// connectReaper skips that only when isReaperImage reports true, which is
// strings.HasSuffix(image, "testcontainers/ryuk:0.14.0"). The digest reference does not
// have that suffix, and connectReaper then calls reaperSpawner.reaper while that call
// already holds the spawner mutex (lookup runs inside reaper). Rewriting only the list
// image name lets the library attach. The daemon still runs ryukImage; inspect is not rewritten.
func startDockerListProxy() (func(), error) {
	realDockerHost = os.Getenv("DOCKER_HOST")
	if realDockerHost == "" {
		realDockerHost = "unix:///var/run/docker.sock"
	}
	sock := fmt.Sprintf("/tmp/pqtrail-ryuk-%d.sock", os.Getpid())
	if err := os.Remove(sock); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	ln, err := net.Listen("unix", sock)
	if err != nil {
		return nil, err
	}
	transport := &http.Transport{
		DisableCompression: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dialDocker(ctx, realDockerHost)
		},
	}
	target, err := url.Parse("http://docker")
	if err != nil {
		_ = ln.Close()
		return nil, err
	}
	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Header.Set("Accept-Encoding", "identity")
		},
		ModifyResponse: rewriteRyukListImage,
	}
	srv := &http.Server{
		Handler:           proxy,
		ReadHeaderTimeout: time.Minute,
	}
	go func() { _ = srv.Serve(ln) }()
	if err := os.Setenv("DOCKER_HOST", "unix://"+sock); err != nil {
		_ = srv.Close()
		return nil, err
	}
	return func() {
		_ = srv.Close()
		_ = os.Remove(sock)
	}, nil
}

func dialDocker(ctx context.Context, host string) (net.Conn, error) {
	var d net.Dialer
	switch {
	case strings.HasPrefix(host, "unix://"):
		return d.DialContext(ctx, "unix", strings.TrimPrefix(host, "unix://"))
	case strings.HasPrefix(host, "tcp://"):
		return d.DialContext(ctx, "tcp", strings.TrimPrefix(host, "tcp://"))
	default:
		return nil, fmt.Errorf("docker host %s", host)
	}
}

func rewriteRyukListImage(resp *http.Response) error {
	if resp.Request == nil || !strings.HasSuffix(resp.Request.URL.Path, "/containers/json") {
		return nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	body = bytes.ReplaceAll(body, []byte(ryukImage), []byte("testcontainers/ryuk:0.14.0"))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
	resp.Header.Del("Transfer-Encoding")
	return nil
}

// startPinnedRyuk creates the container lookupContainer selects: name reaper_<sessionID>,
// the three labels it filters on, and the binds, published port, and empty env newReaper
// uses when no Ryuk timeout is configured. The image is the digest reference.
func startPinnedRyuk(ctx context.Context) error {
	if testSessionID == "" {
		return fmt.Errorf("TESTCONTAINERS_SESSION_ID is empty")
	}
	name := reaperContainerName()
	_, _ = docker(ctx, "rm", "-f", name)
	socket := "/var/run/docker.sock"
	out, err := docker(ctx, "run", "-d", "--name", name, "--rm",
		"--network", "bridge",
		"-p", "0:8080",
		"-v", socket+":"+socket,
		"--label", labelBase+"=true",
		"--label", labelLang+"=go",
		"--label", labelVersion+"=0.45.0",
		"--label", labelSessionID+"="+testSessionID,
		"--label", labelReaper+"=true",
		"--label", labelRyuk+"=true",
		ryukImage,
	)
	if err != nil {
		return fmt.Errorf("start ryuk: %w: %s", err, out)
	}
	deadline := time.Now().Add(60 * time.Second)
	var logs string
	for {
		logs, _ = docker(ctx, "logs", name)
		if strings.Contains(logs, "Started") {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			state, _ := docker(ctx, "inspect", "--format", "{{.State.Status}} {{.Config.Image}}", name)
			return fmt.Errorf("ryuk %s did not log Started (%s): %s", name, strings.TrimSpace(state), logs)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func stopPinnedRyuk() {
	if testSessionID == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, _ = docker(ctx, "rm", "-f", reaperContainerName())
}

func docker(ctx context.Context, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "docker", args...)
	env := make([]string, 0, len(os.Environ())+1)
	for _, e := range os.Environ() {
		if strings.HasPrefix(e, "DOCKER_HOST=") {
			continue
		}
		env = append(env, e)
	}
	if realDockerHost != "" {
		env = append(env, "DOCKER_HOST="+realDockerHost)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestRyukRunningContainerMatchesPinnedDigest(t *testing.T) {
	if err := startPinnedRyukOnce(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	name := reaperContainerName()
	ids, err := docker(ctx, "ps", "-aq",
		"--filter", "label="+labelSessionID+"="+testSessionID,
		"--filter", "label="+labelReaper+"=true",
		"--filter", "label="+labelRyuk+"=true",
		"--filter", "name="+name,
	)
	if err != nil {
		t.Fatalf("%v: %s", err, ids)
	}
	found := strings.Fields(ids)
	if len(found) != 1 {
		t.Fatalf("reaper containers for %s: %d (%q)", name, len(found), strings.TrimSpace(ids))
	}
	ref, err := docker(ctx, "inspect", "--format", "{{.Config.Image}}", name)
	if err != nil {
		t.Fatalf("%v: %s", err, ref)
	}
	ref = strings.TrimSpace(ref)
	got, err := docker(ctx, "inspect", "--format", "{{.Image}}", name)
	if err != nil {
		t.Fatalf("%v: %s", err, got)
	}
	got = strings.TrimSpace(got)
	pinned, err := docker(ctx, "image", "inspect", "--format", "{{.Id}}", ryukImage)
	if err != nil {
		t.Fatalf("%v: %s", err, pinned)
	}
	pinned = strings.TrimSpace(pinned)
	fmt.Printf("ryuk ref=%s containerImageID=%s pinnedImageID=%s\n", ref, got, pinned)
	if got != pinned {
		t.Fatalf("reaper image id %s, pinned image id %s, ref %s", got, pinned, ref)
	}
	digest := strings.TrimPrefix(ryukImage, "testcontainers/ryuk:0.14.0@")
	if !strings.Contains(ref, digest) {
		t.Fatalf("reaper image reference %s", ref)
	}
}
