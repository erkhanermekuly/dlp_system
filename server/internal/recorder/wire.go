package recorder

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Messages between the shell wrapper (running as the logged-in user) and the daemon, over the local socket.
// Each frame is a 4-byte big-endian length and a JSON object.
//
//	wrapper → daemon: start (once per connection, first), part, end
//	daemon → wrapper: state (after start and whenever recording is switched on or off), ack (a part is spooled)
//	PAM hook → daemon: pam (the only message of its connection, from root only); daemon → hook: ack
//
// The wrapper never sends keyboard input: the relay copies input to the terminal without looking at it.
const (
	MsgStart = "start"
	MsgPart  = "part"
	MsgEnd   = "end"
	MsgState = "state"
	MsgAck   = "ack"
	MsgPAM   = "pam"
)

// maxFrame bounds one message: a part of at most 1 MiB with its envelope.
const maxFrame = MaxBody + 64<<10

// Message is one frame.
type Message struct {
	Type string `json:"type"`

	// start: the login (a UUID the wrapper makes once per login and keeps across reconnections) and what sshd told it.
	// The daemon takes the account from the socket peer, not from Username.
	Login         string `json:"login,omitempty"`
	Username      string `json:"username,omitempty"`
	ClientAddress string `json:"client_address,omitempty"`
	StartedAt     string `json:"started_at,omitempty"`
	Terminal      bool   `json:"terminal,omitempty"`
	Command       string `json:"command,omitempty"` // what the client asked to run; "" for the login shell

	// part: the wrapper numbers its parts 1, 2, 3… within the login; the daemon assigns session and seq.
	Piece int64 `json:"piece,omitempty"`
	Part  *Part `json:"part,omitempty"`

	// end
	EndedAt   string `json:"ended_at,omitempty"`
	EndReason string `json:"end_reason,omitempty"`

	// state: whether output is recorded now, and whether the user is to be told so (show_indicator).
	Record bool `json:"record,omitempty"`
	Notice bool `json:"notice,omitempty"`

	// pam: "open" or "close" of a PAM session of sshd, with Username and ClientAddress from PAM, and PID the sshd
	// process that opened it: every process of that SSH connection, the wrapper included, descends from it.
	PAM     string `json:"pam,omitempty"`
	Service string `json:"service,omitempty"`
	PID     int    `json:"pid,omitempty"`
	// Cgroup is the cgroup of that sshd process: the logind session scope (".../session-N.scope") holds every
	// process of the connection and, unlike /proc, stays readable when /proc is mounted with hidepid.
	Cgroup string `json:"cgroup,omitempty"`
	// Reason and Detail say why no wrapper is to be expected: "own_command" (sshd gives the account a ForceCommand of
	// its own, Detail is that command) or "no_shell" (the account has no shell, Detail is it). "" when one is.
	Reason string `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
	// At is when the hook saw the event, for a report it queued on disk while the daemon was not running.
	At string `json:"at,omitempty"`
}

// WriteMessage writes one frame.
func WriteMessage(w io.Writer, m *Message) error {
	var body bytes.Buffer
	encoder := json.NewEncoder(&body)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(m); err != nil {
		return err
	}
	if body.Len() > maxFrame {
		return errors.New("message too large")
	}
	frame := make([]byte, 4, 4+body.Len())
	binary.BigEndian.PutUint32(frame, uint32(body.Len()))
	_, err := w.Write(append(frame, body.Bytes()...))
	return err
}

// ReadMessage reads one frame.
func ReadMessage(r io.Reader) (*Message, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(head[:])
	if size == 0 || size > maxFrame {
		return nil, fmt.Errorf("frame of %d bytes", size)
	}
	body := make([]byte, size)
	if _, err := io.ReadFull(r, body); err != nil {
		return nil, err
	}
	var m Message
	if err := json.Unmarshal(body, &m); err != nil {
		return nil, err
	}
	return &m, nil
}
