package recorder

import (
	"errors"
	"net"
	"sync"
	"time"
)

// linkQueueLimit bounds the parts a wrapper holds while the daemon has not confirmed them (daemon restarting).
// Beyond it the oldest are dropped: the session goes on, the record gets a hole.
const linkQueueLimit = 16 << 20

// Link is the wrapper's side of the socket: it hands parts to the daemon without ever making the terminal wait,
// keeps the parts until the daemon confirms them, and reconnects when the daemon restarts.
type Link struct {
	dial    func() (net.Conn, error)
	start   Message
	onState func(record, notice bool)
	retry   time.Duration

	mu        sync.Mutex
	conn      net.Conn
	queue     []*queued
	size      int
	next      int64
	record    bool
	notice    bool
	end       *Message
	endSent   bool
	endDone   chan struct{}
	closed    bool
	retrying  bool
	dropped   int
	wake      chan struct{}
	writerRun sync.Once
}

type queued struct {
	piece int64
	part  *Part
	size  int
	sent  bool
}

// NewLink prepares the link of one login. onState is called (from another goroutine) when the daemon switches
// recording on or off.
func NewLink(dial func() (net.Conn, error), start Message, onState func(record, notice bool)) *Link {
	start.Type = MsgStart
	if onState == nil {
		onState = func(bool, bool) {}
	}
	return &Link{dial: dial, start: start, onState: onState, retry: 5 * time.Second,
		endDone: make(chan struct{}), wake: make(chan struct{}, 1)}
}

// Connect makes the first connection and waits for the daemon's first answer.
func (l *Link) Connect() error {
	l.writerRun.Do(func() { go l.writer() })
	conn, state, err := l.handshake()
	if err != nil {
		return err
	}
	l.attach(conn, state)
	return nil
}

// KeepTrying reconnects in the background until the daemon answers; for a login that started while it was away.
func (l *Link) KeepTrying() {
	l.writerRun.Do(func() { go l.writer() })
	l.reconnect()
}

// Assume records provisionally while the daemon has not answered: the parts wait in the queue, and once the daemon
// answers it takes those it is to record and drops the others.
func (l *Link) Assume() {
	l.mu.Lock()
	if l.conn == nil {
		l.record = true
	}
	l.mu.Unlock()
}

// Recording tells whether output is to be recorded now.
func (l *Link) Recording() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.record
}

// Connected tells whether the daemon is reachable now.
func (l *Link) Connected() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.conn != nil
}

// Dropped is the number of parts given up because the daemon did not take them in time.
func (l *Link) Dropped() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.dropped
}

// Send queues a part for the daemon. It never blocks on the socket.
func (l *Link) Send(p Part) {
	size := 0
	for _, e := range p.Events {
		size += len(e.Data) + 16
	}
	l.mu.Lock()
	l.next++
	l.queue = append(l.queue, &queued{piece: l.next, part: &p, size: size})
	l.size += size
	for l.size > linkQueueLimit && len(l.queue) > 1 {
		l.size -= l.queue[0].size
		l.queue = l.queue[1:]
		l.dropped++
	}
	l.mu.Unlock()
	l.poke()
}

// End reports the end of the login and waits at most wait for the daemon to receive it with the parts before it.
// If the daemon is away the end is lost and the server in time marks the session «Запись прервана».
func (l *Link) End(endedAt time.Time, reason string, wait time.Duration) bool {
	l.mu.Lock()
	if l.end == nil {
		l.end = &Message{Type: MsgEnd, EndedAt: Stamp(endedAt), EndReason: reason}
	}
	connected := l.conn != nil
	l.mu.Unlock()
	if !connected {
		l.writerRun.Do(func() { go l.writer() })
		if conn, state, err := l.handshake(); err == nil {
			l.attach(conn, state)
		}
	}
	l.poke()
	delivered := false
	select {
	case <-l.endDone:
		delivered = true
	case <-time.After(wait):
	}
	l.Close()
	return delivered
}

// Close drops the connection for good.
func (l *Link) Close() {
	l.mu.Lock()
	l.closed = true
	conn := l.conn
	l.conn = nil
	l.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
	l.poke()
}

func (l *Link) poke() {
	select {
	case l.wake <- struct{}{}:
	default:
	}
}

func (l *Link) handshake() (net.Conn, *Message, error) {
	conn, err := l.dial()
	if err != nil {
		return nil, nil, err
	}
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if err := WriteMessage(conn, &l.start); err != nil {
		conn.Close()
		return nil, nil, err
	}
	state, err := ReadMessage(conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if state.Type != MsgState {
		conn.Close()
		return nil, nil, errors.New("the daemon did not answer with a state")
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, state, nil
}

func (l *Link) attach(conn net.Conn, state *Message) {
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		conn.Close()
		return
	}
	l.conn = conn
	for _, q := range l.queue {
		q.sent = false // the daemon recognises what it has already
	}
	l.mu.Unlock()
	l.apply(state)
	go l.reader(conn)
	l.poke()
}

func (l *Link) apply(m *Message) {
	l.mu.Lock()
	changed := m.Record != l.record || m.Notice != l.notice
	l.record, l.notice = m.Record, m.Notice
	l.mu.Unlock()
	if changed {
		l.onState(m.Record, m.Notice)
	}
}

func (l *Link) reader(conn net.Conn) {
	for {
		m, err := ReadMessage(conn)
		if err != nil {
			l.broken(conn)
			return
		}
		switch m.Type {
		case MsgState:
			l.apply(m)
		case MsgAck:
			l.mu.Lock()
			for len(l.queue) > 0 && l.queue[0].piece <= m.Piece {
				l.size -= l.queue[0].size
				l.queue = l.queue[1:]
			}
			l.mu.Unlock()
		}
	}
}

func (l *Link) broken(conn net.Conn) {
	conn.Close()
	l.mu.Lock()
	if l.conn != conn {
		l.mu.Unlock()
		return
	}
	l.conn = nil
	l.mu.Unlock()
	l.reconnect()
}

func (l *Link) reconnect() {
	l.mu.Lock()
	if l.retrying || l.closed || l.conn != nil {
		l.mu.Unlock()
		return
	}
	l.retrying = true
	l.mu.Unlock()
	go func() {
		defer func() {
			l.mu.Lock()
			l.retrying = false
			l.mu.Unlock()
		}()
		for {
			time.Sleep(l.retry)
			l.mu.Lock()
			stop := l.closed || l.conn != nil
			l.mu.Unlock()
			if stop {
				return
			}
			if conn, state, err := l.handshake(); err == nil {
				l.attach(conn, state)
				return
			}
		}
	}()
}

// writer sends queued parts, then the end, over the current connection.
func (l *Link) writer() {
	for {
		<-l.wake
		for {
			l.mu.Lock()
			conn, closed := l.conn, l.closed
			var next *queued
			for _, q := range l.queue {
				if !q.sent {
					next = q
					break
				}
			}
			end := l.end
			if l.endSent {
				end = nil
			}
			l.mu.Unlock()
			if conn == nil {
				if closed {
					return
				}
				break
			}
			var m *Message
			if next != nil {
				m = &Message{Type: MsgPart, Piece: next.piece, Part: next.part}
			} else if end != nil {
				m = end
			} else {
				break
			}
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if err := WriteMessage(conn, m); err != nil {
				go l.broken(conn)
				break
			}
			l.mu.Lock()
			if next != nil {
				next.sent = true
			}
			l.mu.Unlock()
			if next == nil { // the end is written: the daemon has everything
				l.mu.Lock()
				if !l.endSent {
					l.endSent = true
					close(l.endDone)
				}
				l.mu.Unlock()
				break
			}
		}
	}
}
