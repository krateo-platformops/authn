package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const socketEnv = "KRATEO_PAM_SOCKET"

// socketReply is the one line the session answers on the socket. It never
// carries the step-up token.
type socketReply struct {
	Token  string    `json:"token,omitempty"`
	Expiry time.Time `json:"expiry,omitempty"`
	Error  string    `json:"error,omitempty"`
}

// checkPeer accepts only a peer with the session's own uid.
func checkPeer(peer, own uint32) error {
	if peer != own {
		return errors.New("peer uid is not the session's uid")
	}
	return nil
}

// tokenSource is what the socket serves.
type tokenSource interface {
	get(now time.Time) (string, time.Time, error)
}

type socketServer struct {
	ln      *net.UnixListener
	src     tokenSource
	ownUID  uint32
	peerUID func(*net.UnixConn) (uint32, error)
	now     func() time.Time
}

// serve answers each connection with one reply, after the peer-uid check, and
// returns when the listener closes.
func (s *socketServer) serve() {
	for {
		c, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		go s.handle(c)
	}
}

func (s *socketServer) handle(c *net.UnixConn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	uid, err := s.peerUID(c)
	if err == nil {
		err = checkPeer(uid, s.ownUID)
	}
	if err != nil {
		// Nothing is written to a peer that failed the check.
		return
	}
	var r socketReply
	tok, exp, gerr := s.src.get(s.now())
	if gerr != nil {
		r.Error = gerr.Error()
	} else {
		r.Token, r.Expiry = tok, exp
	}
	_ = json.NewEncoder(c).Encode(&r)
}

// listenSocket creates the socket inside dir, readable by its owner only.
func listenSocket(path string) (*net.UnixListener, error) {
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	return ln, nil
}

// fetchToken is the client side: it connects to the session's socket.
func fetchToken(path string) (string, time.Time, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("cannot reach the session at %s (is it still running?): %w", path, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	b, err := io.ReadAll(io.LimitReader(c, 1<<16))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("reading the session's answer: %w", err)
	}
	if len(b) == 0 {
		return "", time.Time{}, errors.New("the session refused this process (different user?)")
	}
	var r socketReply
	if err := json.Unmarshal(b, &r); err != nil {
		return "", time.Time{}, errors.New("the session's answer is not valid")
	}
	if r.Error != "" {
		return "", time.Time{}, errors.New(r.Error)
	}
	if r.Token == "" || r.Expiry.IsZero() {
		return "", time.Time{}, errors.New("the session's answer has no token")
	}
	return r.Token, r.Expiry, nil
}
