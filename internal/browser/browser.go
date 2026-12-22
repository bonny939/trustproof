package browser

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// Find returns a path to Chrome or Edge, or empty if none is installed.
func Find() string {
	if p := os.Getenv("TRUSTPROOF_CHROME"); p != "" {
		return p
	}
	var names []string
	switch runtime.GOOS {
	case "windows":
		var dirs []string
		for _, e := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if v := os.Getenv(e); v != "" {
				dirs = append(dirs, v)
			}
		}
		for _, d := range dirs {
			for _, rel := range []string{`Google\Chrome\Application\chrome.exe`, `Microsoft\Edge\Application\msedge.exe`} {
				p := filepath.Join(d, rel)
				if _, err := os.Stat(p); err == nil {
					return p
				}
			}
		}
		return ""
	case "darwin":
		names = []string{"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"}
	default:
		names = []string{"google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"}
	}
	for _, n := range names {
		if strings.Contains(n, "/") {
			if _, err := os.Stat(n); err == nil {
				return n
			}
			continue
		}
		if p, err := exec.LookPath(n); err == nil {
			return p
		}
	}
	return ""
}

// Chrome is a running headless browser we control.
type Chrome struct {
	cmd     *exec.Cmd
	userDir string
	devHost string
	timeout time.Duration
}

// Launch starts a headless Chrome. width and height set the window size.
func Launch(path string, width, height int, timeout time.Duration) (*Chrome, error) {
	dir, err := os.MkdirTemp("", "trustproof-chrome-")
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(path,
		"--headless=new", "--disable-gpu", "--no-first-run", "--no-default-browser-check",
		"--no-sandbox", "--disable-dev-shm-usage", "--hide-scrollbars",
		"--remote-debugging-port=0", "--remote-allow-origins=*",
		fmt.Sprintf("--user-data-dir=%s", dir), fmt.Sprintf("--window-size=%d,%d", width, height),
		"about:blank")
	stderr, err := cmd.StderrPipe()
	if err != nil {
		os.RemoveAll(dir)
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf("could not start the browser at %s: %w", path, err)
	}
	c := &Chrome{cmd: cmd, userDir: dir, timeout: timeout}
	// Chrome prints "DevTools listening on ws://127.0.0.1:PORT/devtools/browser/..."
	line, err := waitFor(stderr, "DevTools listening on ", timeout)
	go io.Copy(io.Discard, stderr)
	if err != nil {
		c.Close()
		return nil, fmt.Errorf("the browser did not report a debug address: %w", err)
	}
	wsURL := strings.TrimSpace(strings.TrimPrefix(line, "DevTools listening on "))
	host := strings.TrimPrefix(wsURL, "ws://")
	c.devHost = host[:strings.IndexByte(host, '/')]
	return c, nil
}

func waitFor(r io.Reader, prefix string, timeout time.Duration) (string, error) {
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		buf := bufioScanner(r)
		for buf.scan() {
			if i := strings.Index(buf.text, prefix); i >= 0 {
				ch <- res{buf.text[i:], nil}
				return
			}
		}
		ch <- res{"", errors.New("the browser closed before it was ready")}
	}()
	select {
	case r := <-ch:
		return r.line, r.err
	case <-time.After(timeout):
		return "", errors.New("timed out waiting for the browser")
	}
}

// Close stops Chrome and removes its temporary profile.
func (c *Chrome) Close() {
	if c.cmd != nil && c.cmd.Process != nil {
		c.cmd.Process.Kill()
		c.cmd.Wait()
	}
	if c.userDir != "" {
		os.RemoveAll(c.userDir)
	}
}

// Open creates a fresh tab and returns a session wired to it.
func (c *Chrome) Open() (*Session, error) {
	// A new, isolated browsing context keeps each identity's cookies apart.
	ctxID, err := c.newContext()
	if err != nil {
		return nil, err
	}
	target, err := c.put(fmt.Sprintf("/json/new?about:blank&browserContextId=%s", ctxID))
	if err != nil {
		return nil, err
	}
	var t struct {
		WS string `json:"webSocketDebuggerUrl"`
		ID string `json:"id"`
	}
	if err := json.Unmarshal(target, &t); err != nil || t.WS == "" {
		return nil, fmt.Errorf("the browser did not open a page")
	}
	conn, err := dial(t.WS, c.timeout)
	if err != nil {
		return nil, err
	}
	s := &Session{c: c, ws: conn, timeout: c.timeout, buffered: map[string]json.RawMessage{}}
	for _, m := range []string{"Page.enable", "Runtime.enable", "Network.enable", "DOM.enable"} {
		if _, err := s.call(m, nil); err != nil {
			s.Close()
			return nil, err
		}
	}
	return s, nil
}

func (c *Chrome) newContext() (string, error) {
	// Target.createBrowserContext over the browser-level endpoint via HTTP is
	// not exposed, so use a short-lived browser websocket for this one call.
	target, err := c.put("/json/version")
	if err != nil {
		return "", err
	}
	var v struct {
		WS string `json:"webSocketDebuggerUrl"`
	}
	json.Unmarshal(target, &v)
	if v.WS == "" {
		return "", fmt.Errorf("could not reach the browser endpoint")
	}
	conn, err := dial(v.WS, c.timeout)
	if err != nil {
		return "", err
	}
	defer conn.close()
	bs := &Session{ws: conn, timeout: c.timeout, buffered: map[string]json.RawMessage{}}
	res, err := bs.call("Target.createBrowserContext", nil)
	if err != nil {
		return "", err
	}
	var out struct {
		ID string `json:"browserContextId"`
	}
	json.Unmarshal(res, &out)
	return out.ID, nil
}

func (c *Chrome) put(path string) ([]byte, error) {
	req, _ := http.NewRequest("PUT", "http://"+c.devHost+path, nil)
	resp, err := (&http.Client{Timeout: c.timeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

// tiny scanner that keeps long lines (Chrome can print long ws URLs)
type scanner struct {
	r    *bufioReader
	text string
}

func bufioScanner(r io.Reader) *scanner { return &scanner{r: newBufioReader(r)} }
func (s *scanner) scan() bool {
	line, err := s.r.ReadString('\n')
	if line == "" && err != nil {
		return false
	}
	s.text = strings.TrimRight(line, "\r\n")
	return true
}

// Decode a base64 screenshot into PNG bytes.
func decodePNG(b64 string) ([]byte, error) {
	out, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return nil, err
	}
	if !bytes.HasPrefix(out, []byte("\x89PNG")) {
		return nil, fmt.Errorf("the browser returned something that is not a PNG")
	}
	return out, nil
}

// base64decode is used by PrintPDF (kept here to share the import).
func base64decode(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }

// RenderPDF opens a local HTML file in a fresh tab and prints it to PDF.
func (c *Chrome) RenderPDF(htmlPath string) ([]byte, error) {
	s, err := c.Open()
	if err != nil {
		return nil, err
	}
	defer s.Close()
	abs, err := filepath.Abs(htmlPath)
	if err != nil {
		return nil, err
	}
	u := "file://" + filepath.ToSlash(abs)
	if runtime.GOOS == "windows" {
		u = "file:///" + filepath.ToSlash(abs)
	}
	if err := s.Navigate(u); err != nil {
		return nil, err
	}
	return s.PrintPDF()
}
