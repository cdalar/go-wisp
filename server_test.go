package wisp

import (
	"bytes"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// client is a test Wisp client that speaks as v86's adapter does: v1, a
// CONNECT to an address, and DATA right after it, without waiting.
type client struct {
	t  *testing.T
	ws *websocket.Conn
}

func serve(t *testing.T, s *Server) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	return srv
}

func dial(t *testing.T, srv *httptest.Server) *client {
	t.Helper()
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ws.Close() })
	return &client{t: t, ws: ws}
}

func (c *client) send(b []byte) {
	c.t.Helper()
	if err := c.ws.WriteMessage(websocket.BinaryMessage, b); err != nil {
		c.t.Fatal(err)
	}
}

func (c *client) connect(stream uint32, typ byte, addr string) {
	c.t.Helper()
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		c.t.Fatal(err)
	}
	var p uint16
	for _, d := range port {
		p = p*10 + uint16(d-'0')
	}
	payload := []byte{typ, 0, 0}
	binary.LittleEndian.PutUint16(payload[1:], p)
	c.send(encode(typeConnect, stream, append(payload, host...)))
}

func (c *client) next() packet {
	c.t.Helper()
	_ = c.ws.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, b, err := c.ws.ReadMessage()
	if err != nil {
		c.t.Fatal(err)
	}
	p, err := parsePacket(b)
	if err != nil {
		c.t.Fatal(err)
	}
	return p
}

// expectClose reads until stream's CLOSE and returns its reason.
func (c *client) expectClose(stream uint32) byte {
	c.t.Helper()
	for {
		p := c.next()
		if p.typ == typeClose && p.stream == stream {
			return p.payload[0]
		}
	}
}

// echo is a TCP server that writes back what it reads; each connection's
// end is reported on the returned channel.
func echo(t *testing.T) (string, chan struct{}) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	ended := make(chan struct{}, 8)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(c, c)
				_ = c.Close()
				ended <- struct{}{}
			}()
		}
	}()
	return l.Addr().String(), ended
}

// The first packet is the v1 handshake: a CONTINUE on stream 0 with the
// buffer every stream starts with. v86 waits for it to know its credit.
func TestHandshake(t *testing.T) {
	c := dial(t, serve(t, &Server{BufferSize: 7}))
	p := c.next()
	if p.typ != typeContinue || p.stream != 0 || binary.LittleEndian.Uint32(p.payload) != 7 {
		t.Fatalf("first packet: %+v, want CONTINUE 0 with 7", p)
	}
}

// A stream carries data both ways, including the DATA v86 sends before the
// connection is open.
func TestStream(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamTCP, addr)
	c.send(encode(typeData, 1, []byte("hello")))
	var got []byte
	for len(got) < 5 {
		p := c.next()
		if p.typ != typeData || p.stream != 1 {
			t.Fatalf("got %+v, want DATA on 1", p)
		}
		got = append(got, p.payload...)
	}
	if string(got) != "hello" {
		t.Fatalf("echo: %q", got)
	}
}

// The client stops at its credit; without a new CONTINUE a stream would
// hang after BufferSize packets, so the server must renew it.
func TestCreditRenewed(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true, BufferSize: 4}))
	credit := binary.LittleEndian.Uint32(c.next().payload)
	c.connect(1, streamTCP, addr)

	const total = 20
	sent, echoed := 0, 0
	for echoed < total {
		for credit > 0 && sent < total {
			c.send(encode(typeData, 1, []byte{byte(sent)}))
			sent++
			credit--
		}
		p := c.next()
		switch {
		case p.typ == typeContinue && p.stream == 1:
			credit = binary.LittleEndian.Uint32(p.payload)
			if credit == 0 || credit > 4 {
				t.Fatalf("CONTINUE gave %d, want 1..4", credit)
			}
		case p.typ == typeData:
			echoed += len(p.payload)
		default:
			t.Fatalf("unexpected %+v", p)
		}
	}
}

// By default only the public internet is reachable: not the server's own
// loopback, its network, or a cloud's metadata service.
func TestPrivateBlocked(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{}))
	c.next()
	c.connect(1, streamTCP, addr)
	if r := c.expectClose(1); r != ReasonBlocked {
		t.Fatalf("close reason %#x, want blocked", r)
	}
	// A name is checked by the address it resolves to.
	_, port, _ := net.SplitHostPort(addr)
	c.connect(2, streamTCP, "localhost:"+port)
	if r := c.expectClose(2); r != ReasonBlocked {
		t.Fatalf("localhost: close reason %#x, want blocked", r)
	}
}

func TestPortNotAllowed(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true, Ports: []uint16{443}}))
	c.next()
	c.connect(1, streamTCP, addr)
	if r := c.expectClose(1); r != ReasonBlocked {
		t.Fatalf("close reason %#x, want blocked", r)
	}
}

func TestRefused(t *testing.T) {
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := l.Addr().String()
	_ = l.Close()
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamTCP, addr)
	if r := c.expectClose(1); r != ReasonRefused {
		t.Fatalf("close reason %#x, want refused", r)
	}
}

func TestUDPRefused(t *testing.T) {
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamUDP, "127.0.0.1:53")
	if r := c.expectClose(1); r != ReasonInvalid {
		t.Fatalf("close reason %#x, want invalid", r)
	}
}

func TestMaxStreams(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true, MaxStreams: 1}))
	c.next()
	c.connect(1, streamTCP, addr)
	c.connect(2, streamTCP, addr)
	if r := c.expectClose(2); r != ReasonThrottled {
		t.Fatalf("close reason %#x, want throttled", r)
	}
}

// When the remote end closes, the client gets everything it sent and then
// a CLOSE.
func TestRemoteCloses(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		s, err := l.Accept()
		if err == nil {
			_, _ = s.Write([]byte("bye"))
			_ = s.Close()
		}
	}()
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamTCP, l.Addr().String())
	var got []byte
	for {
		p := c.next()
		if p.typ == typeData {
			got = append(got, p.payload...)
			continue
		}
		if p.typ != typeClose || p.payload[0] != ReasonVoluntary {
			t.Fatalf("got %+v, want CLOSE voluntary", p)
		}
		break
	}
	if !bytes.Equal(got, []byte("bye")) {
		t.Fatalf("data before CLOSE: %q", got)
	}
}

// A CLOSE from the client closes the socket.
func TestClientCloses(t *testing.T) {
	addr, ended := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamTCP, addr)
	c.send(encode(typeData, 1, []byte("x")))
	c.next() // the echo: the socket is open
	c.send(encodeClose(1, ReasonVoluntary))
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the socket wasn't closed")
	}
}

// Leaving the WebSocket closes every stream's socket.
func TestDisconnectClosesStreams(t *testing.T) {
	addr, ended := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true}))
	c.next()
	c.connect(1, streamTCP, addr)
	c.send(encode(typeData, 1, []byte("x")))
	c.next()
	_ = c.ws.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("the socket outlived the WebSocket")
	}
}

func TestUnauthorized(t *testing.T) {
	srv := serve(t, &Server{Authorize: func(r *http.Request) bool { return r.URL.Path == "/secret/" }})
	_, resp, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/wrong/", nil)
	if err == nil || resp == nil || resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: err %v, resp %v, want 401", err, resp)
	}
	ws, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/secret/", nil)
	if err != nil {
		t.Fatalf("right token: %v", err)
	}
	_ = ws.Close()
}

// A page on another site can't use the server unless CheckOrigin lets it.
func TestOrigin(t *testing.T) {
	srv := serve(t, &Server{})
	h := http.Header{"Origin": {"https://elsewhere.example"}}
	if _, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http")+"/", h); err == nil {
		t.Fatal("a foreign origin connected")
	}
}

// The rate limit slows a stream down to BytesPerSecond.
func TestRateLimit(t *testing.T) {
	addr, _ := echo(t)
	c := dial(t, serve(t, &Server{AllowPrivate: true, BytesPerSecond: 64 << 10}))
	c.next()
	c.connect(1, streamTCP, addr)
	// The burst is 64 KiB; 128 KiB echoed is 256 KiB through the limit,
	// so at least three seconds' worth beyond the burst.
	chunk := make([]byte, 16<<10)
	start := time.Now()
	got := 0
	for i := 0; i < 8; i++ {
		c.send(encode(typeData, 1, chunk))
	}
	for got < 8*len(chunk) {
		p := c.next()
		if p.typ == typeData {
			got += len(p.payload)
		}
	}
	if d := time.Since(start); d < 2*time.Second {
		t.Fatalf("256 KiB at 64 KiB/s took %v", d)
	}
}
