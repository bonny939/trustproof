// Package browser drives a real Chrome through the DevTools Protocol to
// capture proof: it signs in, navigates, and takes a screenshot of what a
// given user can actually see. It uses only the standard library, so the tool
// stays a single binary; it needs a Chrome or Edge already on the machine.
package browser

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"strings"
	"time"
)

// ws is a minimal WebSocket client: client frames masked, server frames read
// and reassembled, control frames handled. Enough for the DevTools Protocol.
type ws struct {
	conn net.Conn
	r    *bufio.Reader
}

func dial(wsURL string, timeout time.Duration) (*ws, error) {
	u, err := url.Parse(wsURL)
	if err != nil {
		return nil, err
	}
	conn, err := net.DialTimeout("tcp", u.Host, timeout)
	if err != nil {
		return nil, err
	}
	var key [16]byte
	rand.Read(key[:])
	k := base64.StdEncoding.EncodeToString(key[:])
	path := u.Path
	if u.RawQuery != "" {
		path += "?" + u.RawQuery
	}
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n",
		path, u.Host, k)
	br := bufio.NewReaderSize(conn, 1<<20)
	// Read the handshake response headers.
	status, err := br.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, err
	}
	if !strings.Contains(status, "101") {
		conn.Close()
		return nil, fmt.Errorf("the browser refused the debug connection: %s", strings.TrimSpace(status))
	}
	want := accept(k)
	ok := false
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			conn.Close()
			return nil, err
		}
		if strings.EqualFold(strings.TrimSpace(line), "Sec-WebSocket-Accept: "+want) {
			ok = true
		}
		if strings.TrimSpace(line) == "" {
			break
		}
	}
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("the browser gave a bad debug handshake")
	}
	return &ws{conn: conn, r: br}, nil
}

func accept(key string) string {
	h := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(h[:])
}

func (w *ws) send(text []byte) error {
	var mask [4]byte
	rand.Read(mask[:])
	n := len(text)
	var head []byte
	head = append(head, 0x81) // FIN + text
	switch {
	case n < 126:
		head = append(head, byte(0x80|n))
	case n < 65536:
		head = append(head, 0x80|126, byte(n>>8), byte(n))
	default:
		head = append(head, 0x80|127)
		var b [8]byte
		binary.BigEndian.PutUint64(b[:], uint64(n))
		head = append(head, b[:]...)
	}
	head = append(head, mask[:]...)
	buf := make([]byte, len(text))
	for i := range text {
		buf[i] = text[i] ^ mask[i%4]
	}
	if _, err := w.conn.Write(head); err != nil {
		return err
	}
	_, err := w.conn.Write(buf)
	return err
}

// read returns the next complete data message, answering pings itself.
func (w *ws) read() ([]byte, error) {
	var msg []byte
	for {
		var h [2]byte
		if _, err := io.ReadFull(w.r, h[:]); err != nil {
			return nil, err
		}
		fin := h[0]&0x80 != 0
		op := h[0] & 0x0f
		masked := h[1]&0x80 != 0
		n := int(h[1] & 0x7f)
		switch n {
		case 126:
			var e [2]byte
			if _, err := io.ReadFull(w.r, e[:]); err != nil {
				return nil, err
			}
			n = int(binary.BigEndian.Uint16(e[:]))
		case 127:
			var e [8]byte
			if _, err := io.ReadFull(w.r, e[:]); err != nil {
				return nil, err
			}
			n = int(binary.BigEndian.Uint64(e[:]))
		}
		var mask [4]byte
		if masked {
			if _, err := io.ReadFull(w.r, mask[:]); err != nil {
				return nil, err
			}
		}
		payload := make([]byte, n)
		if _, err := io.ReadFull(w.r, payload); err != nil {
			return nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= mask[i%4]
			}
		}
		switch op {
		case 0x9: // ping -> pong
			w.pong(payload)
			continue
		case 0xA: // pong
			continue
		case 0x8: // close
			return nil, io.EOF
		}
		msg = append(msg, payload...)
		if fin {
			return msg, nil
		}
	}
}

func (w *ws) pong(payload []byte) {
	var mask [4]byte
	rand.Read(mask[:])
	head := []byte{0x8A, byte(0x80 | len(payload))}
	head = append(head, mask[:]...)
	for i := range payload {
		head = append(head, payload[i]^mask[i%4])
	}
	w.conn.Write(head)
}

func (w *ws) close() { w.conn.Close() }

func (w *ws) deadline(t time.Time) { w.conn.SetDeadline(t) }

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcMessage struct {
	ID     int             `json:"id"`
	Method string          `json:"method"`
	Result json.RawMessage `json:"result"`
	Params json.RawMessage `json:"params"`
	Error  *rpcError       `json:"error"`
}
