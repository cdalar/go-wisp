// Package wisp is a Wisp v1 server: it carries the TCP connections of a
// client, such as v86's network adapter in a browser, over one WebSocket
// and opens them on the internet.
//
// A Server is an http.Handler. By default it only opens connections to
// public addresses, checked after DNS, so a client can't reach the
// server's own network; Ports narrows the destinations further.
package wisp

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/time/rate"
)

// Defaults for the zero values of Server's fields.
const (
	DefaultBufferSize  = 128
	DefaultMaxStreams  = 64
	DefaultDialTimeout = 10 * time.Second

	// maxPacket bounds a packet from the client: a DATA packet carries a
	// TCP segment (v86 sends at most its MTU), so 64 KiB is plenty.
	maxPacket    = headerLen + 64<<10
	readSize     = 32 << 10
	writeWait    = 30 * time.Second
	minRateBurst = readSize
)

// Server is a Wisp v1 server. Its fields are read when a connection
// arrives; set them before serving.
type Server struct {
	// Ports are the destination ports clients may connect to; empty allows
	// every port.
	Ports []uint16

	// AllowPrivate lets clients reach loopback, private, link-local and
	// other non-public addresses. Leave it off on a server others can use.
	AllowPrivate bool

	// BufferSize is how many DATA packets the server buffers per stream:
	// the credit a client gets in each CONTINUE. Default DefaultBufferSize.
	BufferSize uint32

	// MaxStreams is how many streams one connection may have open at once.
	// Default DefaultMaxStreams.
	MaxStreams int

	// BytesPerSecond limits a connection's traffic, both directions
	// together; 0 is no limit.
	BytesPerSecond int

	// DialTimeout bounds opening a stream. Default DefaultDialTimeout.
	DialTimeout time.Duration

	// Authorize, when set, decides whether a request may open a
	// connection; refused requests get 401. Browsers can't send headers
	// on a WebSocket, so a token usually comes in the URL.
	Authorize func(*http.Request) bool

	// CheckOrigin decides whether a browser page may connect, from its
	// Origin header. nil allows requests without an Origin and requests
	// from the server's own host only.
	CheckOrigin func(*http.Request) bool

	// Logger gets a line per connection and per stream. Default
	// slog.Default().
	Logger *slog.Logger
}

func (s *Server) bufferSize() uint32 {
	if s.BufferSize == 0 {
		return DefaultBufferSize
	}
	return s.BufferSize
}

func (s *Server) maxStreams() int {
	if s.MaxStreams == 0 {
		return DefaultMaxStreams
	}
	return s.MaxStreams
}

func (s *Server) dialTimeout() time.Duration {
	if s.DialTimeout == 0 {
		return DefaultDialTimeout
	}
	return s.DialTimeout
}

func (s *Server) logger() *slog.Logger {
	if s.Logger == nil {
		return slog.Default()
	}
	return s.Logger
}

// ServeHTTP upgrades the request to a WebSocket and serves Wisp on it
// until the client goes away.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.Authorize != nil && !s.Authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	// No subprotocol is chosen: a v2 client sends Sec-WebSocket-Protocol,
	// and the CONTINUE it gets first tells it to speak v1.
	up := websocket.Upgrader{CheckOrigin: s.CheckOrigin}
	ws, err := up.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade has answered the request
	}
	ws.SetReadLimit(maxPacket)

	ctx, cancel := context.WithCancel(r.Context())
	c := &conn{
		s:       s,
		ws:      ws,
		ctx:     ctx,
		streams: map[uint32]*stream{},
		log:     s.logger().With("client", r.RemoteAddr),
	}
	if s.BytesPerSecond > 0 {
		c.limit = rate.NewLimiter(rate.Limit(s.BytesPerSecond), max(s.BytesPerSecond, minRateBurst))
	}
	c.log.Info("wisp: connected")
	err = c.serve()
	cancel()
	c.closeAll()
	_ = ws.Close()
	c.log.Info("wisp: disconnected", "reason", err)
}

// conn is one client's WebSocket and the streams on it.
type conn struct {
	s     *Server
	ws    *websocket.Conn
	ctx   context.Context
	limit *rate.Limiter // nil: no limit
	log   *slog.Logger

	wmu sync.Mutex // one writer at a time on ws

	mu      sync.Mutex
	streams map[uint32]*stream
}

func (c *conn) write(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(writeWait))
	return c.ws.WriteMessage(websocket.BinaryMessage, b)
}

// wait takes n bytes from the connection's rate limit.
func (c *conn) wait(n int) error {
	if c.limit == nil {
		return nil
	}
	for n > 0 {
		k := min(n, c.limit.Burst())
		if err := c.limit.WaitN(c.ctx, k); err != nil {
			return err
		}
		n -= k
	}
	return nil
}

// serve reads the client's packets until the WebSocket ends.
func (c *conn) serve() error {
	// v1: the server speaks first, with the buffer every stream starts with.
	if err := c.write(encodeContinue(0, c.s.bufferSize())); err != nil {
		return err
	}
	for {
		mt, b, err := c.ws.ReadMessage()
		if err != nil {
			return err
		}
		if mt != websocket.BinaryMessage {
			continue
		}
		p, err := parsePacket(b)
		if err != nil {
			return err
		}
		switch p.typ {
		case typeConnect:
			c.connect(p)
		case typeData:
			if st := c.stream(p.stream); st != nil {
				st.push(p.payload)
			}
		case typeClose:
			if st := c.stream(p.stream); st != nil {
				st.close(ReasonVoluntary, false)
			}
		}
		// CONTINUE from a client and INFO (v2) mean nothing to a v1 server.
	}
}

func (c *conn) stream(id uint32) *stream {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.streams[id]
}

func (c *conn) connect(p packet) {
	req, err := parseConnect(p.payload)
	switch {
	case p.stream == 0 || err != nil || req.port == 0 || req.host == "":
		_ = c.write(encodeClose(p.stream, ReasonInvalid))
		return
	case req.streamType != streamTCP:
		_ = c.write(encodeClose(p.stream, ReasonInvalid)) // UDP isn't supported
		return
	}

	c.mu.Lock()
	if _, taken := c.streams[p.stream]; taken {
		c.mu.Unlock()
		return // a second CONNECT for a stream: ignore it
	}
	if len(c.streams) >= c.s.maxStreams() {
		c.mu.Unlock()
		_ = c.write(encodeClose(p.stream, ReasonThrottled))
		return
	}
	ctx, cancel := context.WithCancel(c.ctx)
	st := &stream{
		id:      p.stream,
		c:       c,
		ctx:     ctx,
		cancel:  cancel,
		queue:   make(chan []byte, c.s.bufferSize()),
		granted: c.s.bufferSize(),
		dest:    net.JoinHostPort(req.host, strconv.Itoa(int(req.port))),
	}
	c.streams[p.stream] = st
	c.mu.Unlock()

	go st.run(req.host, req.port)
}

func (c *conn) closeAll() {
	c.mu.Lock()
	all := make([]*stream, 0, len(c.streams))
	for _, st := range c.streams {
		all = append(all, st)
	}
	c.mu.Unlock()
	for _, st := range all {
		st.close(ReasonNetwork, false)
	}
}

// stream is one TCP connection the client opened.
type stream struct {
	id     uint32
	c      *conn
	ctx    context.Context
	cancel context.CancelFunc
	queue  chan []byte // DATA from the client, waiting for the socket
	dest   string

	// credit: what the client may still send, granted in the last CONTINUE.
	cmu      sync.Mutex
	granted  uint32
	received uint32

	// smu orders what the server sends on this stream, so nothing follows
	// its CLOSE: v86 throws on a DATA or CONTINUE for a stream it dropped.
	smu    sync.Mutex
	closed bool
	sock   net.Conn

	up, down atomic.Int64 // bytes, for the log
}

// push queues a DATA packet's payload for the socket.
func (st *stream) push(b []byte) {
	st.cmu.Lock()
	st.received++
	st.cmu.Unlock()
	select {
	case st.queue <- b:
	default:
		// More than the credit it was given: the client isn't counting.
		st.close(ReasonThrottled, true)
	}
}

func (st *stream) run(host string, port uint16) {
	sock, err := st.c.s.dial(st.ctx, host, port)
	if err != nil {
		st.close(closeReason(err), true)
		return
	}
	st.smu.Lock()
	if st.closed {
		st.smu.Unlock()
		_ = sock.Close()
		return
	}
	st.sock = sock
	st.smu.Unlock()
	st.c.log.Info("wisp: stream open", "stream", st.id, "dest", st.dest)

	go st.fromSocket(sock)
	st.toSocket(sock)
}

// toSocket writes the client's data to the socket, renewing the client's
// credit as the queue drains.
func (st *stream) toSocket(sock net.Conn) {
	for {
		var b []byte
		select {
		case <-st.ctx.Done():
			return
		case b = <-st.queue:
		}
		if err := st.c.wait(len(b)); err != nil {
			st.close(ReasonNetwork, true)
			return
		}
		if _, err := sock.Write(b); err != nil {
			st.close(ReasonNetwork, true)
			return
		}
		st.up.Add(int64(len(b)))
		st.renew()
	}
}

// renew sends a CONTINUE once the client has used all its credit and the
// queue has room for at least half a buffer again. The client sends
// nothing more until then, so every packet of the old credit has arrived
// and the new one can't overfill the queue. Each packet the client sent
// is written here, so the last one always gets here to renew.
func (st *stream) renew() {
	st.cmu.Lock()
	defer st.cmu.Unlock()
	if st.received < st.granted {
		return
	}
	size := uint32(cap(st.queue))
	free := size - uint32(len(st.queue))
	if free < (size+1)/2 {
		return // the packets still queued come back here
	}
	st.smu.Lock()
	defer st.smu.Unlock()
	if st.closed {
		return
	}
	if err := st.c.write(encodeContinue(st.id, free)); err != nil {
		return
	}
	st.granted, st.received = free, 0
}

// fromSocket sends what the socket reads to the client.
func (st *stream) fromSocket(sock net.Conn) {
	buf := make([]byte, readSize)
	for {
		n, err := sock.Read(buf)
		if n > 0 {
			if werr := st.c.wait(n); werr != nil {
				st.close(ReasonNetwork, true)
				return
			}
			st.smu.Lock()
			if st.closed {
				st.smu.Unlock()
				return
			}
			werr := st.c.write(encode(typeData, st.id, buf[:n]))
			st.smu.Unlock()
			if werr != nil {
				st.close(ReasonNetwork, false)
				return
			}
			st.down.Add(int64(n))
		}
		if err != nil {
			reason := byte(ReasonNetwork)
			if errors.Is(err, io.EOF) {
				reason = ReasonVoluntary
			}
			st.close(reason, true)
			return
		}
	}
}

// close ends the stream, telling the client with a CLOSE when notify is
// set (not when the client closed it).
func (st *stream) close(reason byte, notify bool) {
	st.smu.Lock()
	if st.closed {
		st.smu.Unlock()
		return
	}
	st.closed = true
	if notify {
		_ = st.c.write(encodeClose(st.id, reason))
	}
	sock := st.sock
	st.smu.Unlock()

	st.cancel()
	if sock != nil {
		_ = sock.Close()
	}
	st.c.mu.Lock()
	delete(st.c.streams, st.id)
	st.c.mu.Unlock()
	st.c.log.Info("wisp: stream closed", "stream", st.id, "dest", st.dest,
		"reason", reason, "up", st.up.Load(), "down", st.down.Load())
}
