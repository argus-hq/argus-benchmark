package wirehttp

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const (
	maxHeaderBytes = 262144
	maxBodyCapture = 65536
	maxChunkedBody = 1048576
)

// Config controls wire-exact HTTP/1.1 keep-alive connections.
type Config struct {
	Host              string
	Port              int
	UseTLS            bool
	DefaultHostHeader []byte
	Timeout           time.Duration
	InsecureTLS       bool
}

// Response captures the status, lowercased headers, and optional body slice.
type Response struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

// Client is a single-goroutine reusable wire-exact HTTP/1.1 keep-alive client.
// It performs zero URL or header normalization so adversarial payloads arrive verbatim.
type Client struct {
	cfg  Config
	conn net.Conn
	br   *bufio.Reader
	req  bytes.Buffer
}

func NewClient(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 5 * time.Second
	}
	return &Client{cfg: cfg}
}

func (c *Client) Close() {
	if c.conn != nil {
		_ = c.conn.Close()
		c.conn = nil
	}
	c.br = nil
}

func (c *Client) connect() error {
	c.Close()
	addr := net.JoinHostPort(c.cfg.Host, strconv.Itoa(c.cfg.Port))
	dialer := &net.Dialer{Timeout: c.cfg.Timeout}
	raw, err := dialer.Dial("tcp", addr)
	if err != nil {
		return err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
	}
	if c.cfg.UseTLS {
		tlsConn := tls.Client(raw, &tls.Config{
			ServerName:         c.cfg.Host,
			InsecureSkipVerify: c.cfg.InsecureTLS, //nolint:gosec // benchmark target may use self-signed cert
		})
		_ = tlsConn.SetDeadline(time.Now().Add(c.cfg.Timeout))
		if err := tlsConn.Handshake(); err != nil {
			_ = raw.Close()
			return err
		}
		c.conn = tlsConn
	} else {
		c.conn = raw
	}
	c.br = bufio.NewReaderSize(c.conn, 32*1024)
	return nil
}

func (c *Client) buildWireRequest(method string, target []byte, headers [][][]byte, body []byte) []byte {
	c.req.Reset()
	if method == "" {
		method = "GET"
	}
	if len(target) == 0 {
		target = []byte("/")
	}
	c.req.WriteString(method)
	c.req.WriteByte(' ')
	c.req.Write(target)
	c.req.WriteString(" HTTP/1.1\r\n")

	hasHost := false
	for _, pair := range headers {
		if len(pair) != 2 {
			continue
		}
		k, v := pair[0], pair[1]
		kl := strings.ToLower(string(k))
		if kl == "host" {
			hasHost = true
		} else if kl == "content-length" || kl == "expect" || kl == "transfer-encoding" || kl == "connection" {
			// Normalize framing headers so HTTP/1.1 keep-alive never desyncs.
			continue
		}
		c.req.Write(k)
		c.req.WriteString(": ")
		c.req.Write(v)
		c.req.WriteString("\r\n")
	}

	if !hasHost {
		c.req.WriteString("Host: ")
		c.req.Write(c.cfg.DefaultHostHeader)
		c.req.WriteString("\r\n")
	}
	if len(body) > 0 {
		c.req.WriteString("Content-Length: ")
		c.req.WriteString(strconv.Itoa(len(body)))
		c.req.WriteString("\r\n")
	}
	c.req.WriteString("Connection: keep-alive\r\n\r\n")
	if len(body) > 0 {
		c.req.Write(body)
	}
	return c.req.Bytes()
}

func readHeaderBlock(br *bufio.Reader) ([]byte, error) {
	var out bytes.Buffer
	for {
		line, err := br.ReadSlice('\n')
		if err != nil {
			if errors.Is(err, bufio.ErrBufferFull) {
				out.Write(line)
				if out.Len() > maxHeaderBytes {
					return nil, errors.New("HTTP response header exceeded max_bytes")
				}
				continue
			}
			return nil, err
		}
		out.Write(line)
		if out.Len() > maxHeaderBytes {
			return nil, errors.New("HTTP response header exceeded max_bytes")
		}
		if bytes.Equal(line, []byte("\r\n")) || bytes.Equal(line, []byte("\n")) {
			return out.Bytes(), nil
		}
	}
}

func readChunkedBody(br *bufio.Reader, capture bool) ([]byte, error) {
	var out bytes.Buffer
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if idx := strings.IndexByte(line, ';'); idx >= 0 {
			line = line[:idx]
		}
		sz, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		if err != nil || sz < 0 {
			return nil, fmt.Errorf("invalid chunk size: %q", line)
		}
		if sz == 0 {
			// Consume optional trailers + final CRLF.
			for {
				tr, err := br.ReadString('\n')
				if err != nil {
					return nil, err
				}
				if tr == "\r\n" || tr == "\n" {
					break
				}
			}
			return out.Bytes(), nil
		}
		if capture && out.Len() < maxChunkedBody {
			want := int64(maxChunkedBody - out.Len())
			if sz <= want {
				if _, err := io.CopyN(&out, br, sz); err != nil {
					return nil, err
				}
			} else {
				if _, err := io.CopyN(&out, br, want); err != nil {
					return nil, err
				}
				if _, err := io.CopyN(io.Discard, br, sz-want); err != nil {
					return nil, err
				}
			}
		} else {
			if _, err := io.CopyN(io.Discard, br, sz); err != nil {
				return nil, err
			}
		}
		// Trailing CRLF after chunk payload.
		var crlf [2]byte
		if _, err := io.ReadFull(br, crlf[:]); err != nil {
			return nil, err
		}
	}
}

// Send dispatches a wire-exact HTTP/1.1 request with 1 automatic reconnect retry on stale sockets.
func (c *Client) Send(method string, target []byte, headers [][][]byte, body []byte, captureBody bool) (Response, error) {
	wire := c.buildWireRequest(method, target, headers, body)
	var lastErr error

	for attempt := 0; attempt < 2; attempt++ {
		if c.conn == nil {
			if err := c.connect(); err != nil {
				lastErr = err
				continue
			}
		}
		_ = c.conn.SetDeadline(time.Now().Add(c.cfg.Timeout))
		if _, err := c.conn.Write(wire); err != nil {
			lastErr = err
			c.Close()
			continue
		}

		hdrBlock, err := readHeaderBlock(c.br)
		if err != nil {
			lastErr = err
			c.Close()
			continue
		}

		lines := bytes.Split(hdrBlock, []byte("\r\n"))
		if len(lines) == 0 {
			c.Close()
			lastErr = errors.New("empty HTTP status line")
			continue
		}
		statusParts := strings.SplitN(string(lines[0]), " ", 3)
		statusCode := 0
		if len(statusParts) >= 2 {
			if code, err := strconv.Atoi(statusParts[1]); err == nil {
				statusCode = code
			}
		}

		respHdrs := make(map[string]string, len(lines))
		for _, hl := range lines[1:] {
			if idx := bytes.IndexByte(hl, ':'); idx > 0 {
				hk := strings.ToLower(strings.TrimSpace(string(hl[:idx])))
				hv := strings.TrimSpace(string(hl[idx+1:]))
				respHdrs[hk] = hv
			}
		}

		var respBody []byte
		te := strings.ToLower(respHdrs["transfer-encoding"])
		clStr, hasCL := respHdrs["content-length"]

		if strings.EqualFold(method, "HEAD") || statusCode == 204 || statusCode == 304 || (statusCode >= 100 && statusCode < 200) {
			// No body.
		} else if strings.Contains(te, "chunked") {
			rb, err := readChunkedBody(c.br, captureBody)
			if err != nil {
				lastErr = err
				c.Close()
				continue
			}
			if captureBody {
				if len(rb) > maxBodyCapture {
					rb = rb[:maxBodyCapture]
				}
				respBody = rb
			}
		} else if hasCL {
			cl, err := strconv.ParseInt(strings.TrimSpace(clStr), 10, 64)
			if err != nil || cl < 0 {
				cl = 0
			}
			if cl > 0 {
				if captureBody {
					nCap := cl
					if nCap > maxBodyCapture {
						nCap = maxBodyCapture
					}
					buf := make([]byte, nCap)
					if _, err := io.ReadFull(c.br, buf); err != nil {
						lastErr = err
						c.Close()
						continue
					}
					if cl > nCap {
						if _, err := io.CopyN(io.Discard, c.br, cl-nCap); err != nil {
							lastErr = err
							c.Close()
							continue
						}
					}
					respBody = buf
				} else {
					if _, err := io.CopyN(io.Discard, c.br, cl); err != nil {
						lastErr = err
						c.Close()
						continue
					}
				}
			}
		} else {
			// Read until EOF (bufio.Reader already preserves any bytes buffered after \r\n\r\n).
			if captureBody {
				rb, _ := io.ReadAll(io.LimitReader(c.br, maxBodyCapture))
				respBody = rb
			}
			_, _ = io.Copy(io.Discard, c.br)
			c.Close()
		}

		if strings.EqualFold(respHdrs["connection"], "close") {
			c.Close()
		}
		return Response{
			StatusCode: statusCode,
			Headers:    respHdrs,
			Body:       respBody,
		}, nil
	}

	if lastErr == nil {
		lastErr = errors.New("request failed")
	}
	return Response{}, lastErr
}

// IsResetError reports whether err represents a TCP connection reset / broken pipe.
func IsResetError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "reset") ||
		strings.Contains(s, "broken pipe") ||
		strings.Contains(s, "forcibly closed") ||
		errors.Is(err, io.EOF) ||
		errors.Is(err, io.ErrUnexpectedEOF)
}
