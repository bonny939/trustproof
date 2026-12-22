package browser

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// Session talks the DevTools Protocol to one tab. It is single-threaded: each
// call reads messages until its own reply arrives, buffering events it passes.
type Session struct {
	c        *Chrome
	ws       *ws
	id       int
	timeout  time.Duration
	buffered map[string]json.RawMessage
}

func (s *Session) Close() {
	if s.ws != nil {
		s.ws.close()
	}
}

func (s *Session) call(method string, params any) (json.RawMessage, error) {
	s.id++
	id := s.id
	msg := map[string]any{"id": id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	raw, _ := json.Marshal(msg)
	s.ws.deadline(time.Now().Add(s.timeout))
	if err := s.ws.send(raw); err != nil {
		return nil, err
	}
	for {
		data, err := s.ws.read()
		if err != nil {
			return nil, fmt.Errorf("%s failed: %w", method, err)
		}
		var m rpcMessage
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.ID == id {
			if m.Error != nil {
				return nil, fmt.Errorf("%s: %s", method, m.Error.Message)
			}
			return m.Result, nil
		}
		if m.Method != "" {
			s.buffered[m.Method] = m.Params
		}
	}
}

// waitEvent blocks until an event of this name arrives (or one already has).
func (s *Session) waitEvent(method string, timeout time.Duration) error {
	if _, ok := s.buffered[method]; ok {
		return nil
	}
	s.ws.deadline(time.Now().Add(timeout))
	for {
		data, err := s.ws.read()
		if err != nil {
			return err
		}
		var m rpcMessage
		if json.Unmarshal(data, &m) != nil {
			continue
		}
		if m.Method == method {
			return nil
		}
		if m.Method != "" {
			s.buffered[m.Method] = m.Params
		}
	}
}

// SetHeaders adds HTTP headers to every request the page makes, for example an
// Authorization bearer token.
func (s *Session) SetHeaders(h map[string]string) error {
	if len(h) == 0 {
		return nil
	}
	_, err := s.call("Network.setExtraHTTPHeaders", map[string]any{"headers": h})
	return err
}

// Navigate loads a URL and waits for the load event.
func (s *Session) Navigate(url string) error {
	delete(s.buffered, "Page.loadEventFired")
	res, err := s.call("Page.navigate", map[string]any{"url": url})
	if err != nil {
		return err
	}
	var out struct {
		ErrorText string `json:"errorText"`
	}
	json.Unmarshal(res, &out)
	if out.ErrorText != "" && out.ErrorText != "net::ERR_ABORTED" {
		return fmt.Errorf("could not load %s: %s", url, out.ErrorText)
	}
	return s.waitEvent("Page.loadEventFired", s.timeout)
}

// Text returns the visible text of the page.
func (s *Session) Text() (string, error) {
	return s.eval("document.body ? document.body.innerText : document.documentElement.innerText")
}

// HTML returns the page's rendered HTML.
func (s *Session) HTML() (string, error) {
	return s.eval("document.documentElement.outerHTML")
}

func (s *Session) eval(expr string) (string, error) {
	res, err := s.call("Runtime.evaluate", map[string]any{"expression": expr, "returnByValue": true})
	if err != nil {
		return "", err
	}
	var out struct {
		Result struct {
			Value json.RawMessage `json:"value"`
		} `json:"result"`
	}
	json.Unmarshal(res, &out)
	var v string
	json.Unmarshal(out.Result.Value, &v)
	return v, nil
}

// Screenshot returns a PNG of the current page.
func (s *Session) Screenshot() ([]byte, error) {
	res, err := s.call("Page.captureScreenshot", map[string]any{"format": "png", "captureBeyondViewport": true})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	json.Unmarshal(res, &out)
	return decodePNG(out.Data)
}

// nodeCenter finds a CSS-selected element and returns its centre in CSS pixels.
func (s *Session) nodeCenter(selector string) (float64, float64, error) {
	res, err := s.call("Runtime.evaluate", map[string]any{
		"expression":    fmt.Sprintf(`(function(){var e=document.querySelector(%q);if(!e)return null;var r=e.getBoundingClientRect();return [r.left+r.width/2, r.top+r.height/2];})()`, selector),
		"returnByValue": true})
	if err != nil {
		return 0, 0, err
	}
	var out struct {
		Result struct {
			Value []float64 `json:"value"`
		} `json:"result"`
	}
	json.Unmarshal(res, &out)
	if len(out.Result.Value) != 2 {
		return 0, 0, fmt.Errorf("could not find %q on the page", selector)
	}
	return out.Result.Value[0], out.Result.Value[1], nil
}

// Click moves the mouse to an element and presses it, like a person would.
func (s *Session) Click(selector string) error {
	x, y, err := s.nodeCenter(selector)
	if err != nil {
		return err
	}
	for _, t := range []string{"mouseMoved", "mousePressed", "mouseReleased"} {
		p := map[string]any{"type": t, "x": x, "y": y}
		if t != "mouseMoved" {
			p["button"], p["buttons"], p["clickCount"] = "left", 1, 1
		}
		if _, err := s.call("Input.dispatchMouseEvent", p); err != nil {
			return err
		}
	}
	return nil
}

// Type focuses an element and types text into it, one character at a time.
func (s *Session) Type(selector, text string) error {
	if _, _, err := s.nodeCenter(selector); err != nil {
		return err
	}
	if _, err := s.call("Runtime.evaluate", map[string]any{
		"expression": fmt.Sprintf(`document.querySelector(%q).focus()`, selector)}); err != nil {
		return err
	}
	for _, r := range text {
		if _, err := s.call("Input.dispatchKeyEvent", map[string]any{"type": "keyDown", "text": string(r)}); err != nil {
			return err
		}
		s.call("Input.dispatchKeyEvent", map[string]any{"type": "keyUp", "text": string(r)})
	}
	return nil
}

// SetCookies installs cookies for a URL before navigation.
func (s *Session) SetCookies(url string, cookies map[string]string) error {
	for name, value := range cookies {
		if _, err := s.call("Network.setCookie", map[string]any{"name": name, "value": value, "url": url}); err != nil {
			return err
		}
	}
	return nil
}

// trimmed error helper used by callers
func short(err error) string { return strings.TrimSpace(err.Error()) }

// PrintPDF renders the current page to a PDF and returns its bytes.
func (s *Session) PrintPDF() ([]byte, error) {
	res, err := s.call("Page.printToPDF", map[string]any{
		"printBackground": true, "preferCSSPageSize": true})
	if err != nil {
		return nil, err
	}
	var out struct {
		Data string `json:"data"`
	}
	json.Unmarshal(res, &out)
	raw, err := base64decode(out.Data)
	if err != nil {
		return nil, err
	}
	if len(raw) < 5 || string(raw[:5]) != "%PDF-" {
		return nil, fmt.Errorf("the browser did not return a PDF")
	}
	return raw, nil
}
