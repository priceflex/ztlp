package ztlp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// routedPacket is one datagram delivered by the shared socket reader.
type routedPacket struct {
	data []byte
	addr *net.UDPAddr
}

// sessionQueueDepth bounds a per-session queue. Overflow drops only that
// session's packet — never another session's.
const sessionQueueDepth = 256

// TransportNode is a ZTLP transport node — binds a UDP socket and processes packets.
//
// A single shared reader goroutine owns the UDP socket (PR #202 review:
// per-client RecvRaw loops consumed and dropped each other's packets).
// Admitted data packets for registered sessions are routed to that
// session's queue; everything else (handshake messages, data for sessions
// without a queue) is offered to the in-progress handshake waiter.
type TransportNode struct {
	conn     *net.UDPConn
	addr     *net.UDPAddr
	pipeline *Pipeline
	mu       sync.RWMutex
	closed   bool

	// readDone is closed when the shared reader exits (socket closed).
	readDone chan struct{}

	// queues maps a session ID to its packet queue, filled by readLoop.
	queuesMu sync.Mutex
	queues   map[SessionID]chan *routedPacket

	// handshakeCh carries datagrams that are not routable session data —
	// handshake messages (HELLO / HELLO_ACK / msg3) or data for a session
	// with no queue. Capacity 1: at most one handshake is in flight per
	// transport in practice (Listener.AcceptContext serializes handshakes;
	// a Client handshakes alone on its own transport).
	handshakeCh chan *routedPacket
}

// NewTransportNode binds a new UDP transport node.
func NewTransportNode(bindAddr string) (*TransportNode, error) {
	addr, err := net.ResolveUDPAddr("udp", bindAddr)
	if err != nil {
		return nil, fmt.Errorf("ztlp: resolve bind address: %w", err)
	}

	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("ztlp: bind UDP: %w", err)
	}

	t := &TransportNode{
		conn:        conn,
		addr:        addr,
		pipeline:    NewPipeline(),
		readDone:    make(chan struct{}),
		queues:      make(map[SessionID]chan *routedPacket),
		handshakeCh: make(chan *routedPacket, 1),
	}
	go t.readLoop()
	return t, nil
}

// readLoop is the single socket reader. It never applies a socket read
// deadline: cancellation is per-waiter via context, so a cancel-only
// RecvContext never blocks inside a shared ReadFromUDP (PR #202 review).
//
// Admission (pipeline.Process) runs exactly once per packet, here at
// receipt, so no packet is ever consumed twice by two receivers.
func (t *TransportNode) readLoop() {
	defer close(t.readDone)
	buf := make([]byte, MaxPacketSize)
	for {
		n, addr, err := t.conn.ReadFromUDP(buf)
		if err != nil {
			return // socket closed or fatal read error
		}
		data := make([]byte, n)
		copy(data, buf[:n])

		// Route admitted data packets whose session has a registered queue
		// to that queue. Pipeline admission runs HERE (once per packet, at
		// receipt) so a packet is never consumed twice by two receivers.
		// Sessions WITHOUT a queue (e.g. transport-level tests that only
		// call Pipeline().RegisterSession) fall through to the handshake
		// channel so RecvData can still deliver them in order.
		if t.pipeline.Process(data) == AdmissionPass {
			if hdr, err := ParseDataHeader(data); err == nil {
				if q := t.queueFor(hdr.SessionID); q != nil {
					select {
					case q <- &routedPacket{data: data, addr: addr}:
						continue
					default:
						// Queue full: drop this session's packet only.
						continue
					}
				}
			}
		}

		// Not routed: offer to a handshake / RecvData waiter (HELLO /
		// HELLO_ACK / msg3, or data for a session without a queue).
		pkt := &routedPacket{data: data, addr: addr}
		select {
		case t.handshakeCh <- pkt:
		default:
			// No waiter: the datagram is not ours to keep.
		}
	}
}

// queueFor returns the queue for a session, or nil if none is registered.
func (t *TransportNode) queueFor(sid SessionID) chan *routedPacket {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()
	return t.queues[sid]
}

// registerSessionQueue creates the per-session packet queue. Called when a
// session is registered in the pipeline (handshake completion, either side).
func (t *TransportNode) registerSessionQueue(sid SessionID) {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()
	if _, ok := t.queues[sid]; !ok {
		t.queues[sid] = make(chan *routedPacket, sessionQueueDepth)
	}
}

// unregisterSessionQueue removes and closes the per-session packet queue.
func (t *TransportNode) unregisterSessionQueue(sid SessionID) {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()
	if q, ok := t.queues[sid]; ok {
		delete(t.queues, sid)
		close(q)
	}
}

// closeAllSessionQueues closes every session queue (listener shutdown), so
// blocked RecvDataForSession calls wake with a clean error.
func (t *TransportNode) closeAllSessionQueues() {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()
	for sid, q := range t.queues {
		close(q)
		delete(t.queues, sid)
	}
}

// waitHandshake waits for the next datagram offered by the shared reader
// (a handshake message, or data no session queue claimed).
func (t *TransportNode) waitHandshake(ctx context.Context) (*routedPacket, error) {
	select {
	case pkt := <-t.handshakeCh:
		return pkt, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.readDone:
		return nil, errors.New("ztlp: transport closed")
	}
}

// LocalAddr returns the local UDP address.
func (t *TransportNode) LocalAddr() *net.UDPAddr {
	return t.conn.LocalAddr().(*net.UDPAddr)
}

// Pipeline returns the admission pipeline for session management.
func (t *TransportNode) Pipeline() *Pipeline {
	return t.pipeline
}

// RegisterSession registers a session in the pipeline AND creates its
// per-session receive queue on the shared transport reader, so inbound
// data packets for this session are routed to it instead of being offered
// to handshake waiters (PR #202 review: clients sharing one Listener used
// to consume and drop each other's packets).
func (t *TransportNode) RegisterSession(session *SessionState) {
	t.pipeline.RegisterSession(session)
	t.registerSessionQueue(session.SessionID)
}

// RemoveSession removes a session from the pipeline and closes its queue.
func (t *TransportNode) RemoveSession(sessionID SessionID) {
	t.pipeline.RemoveSession(sessionID)
	t.unregisterSessionQueue(sessionID)
}

// Close closes the transport and stops the shared reader.
func (t *TransportNode) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	err := t.conn.Close()
	<-t.readDone
	return err
}

// SendRaw sends raw bytes to a destination.
func (t *TransportNode) SendRaw(data []byte, dest *net.UDPAddr) (int, error) {
	return t.conn.WriteToUDP(data, dest)
}

// RecvRaw receives one raw datagram intended for an in-progress handshake
// (HELLO, HELLO_ACK, msg3). Once sessions are registered, their data
// packets are routed to per-session queues and received through RecvData /
// RecvDataForSession instead — RecvRaw no longer competes with session
// receives for the shared socket.
func (t *TransportNode) RecvRaw(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	pkt, err := t.waitHandshake(ctx)
	if err != nil {
		return nil, nil, err
	}
	return pkt.data, pkt.addr, nil
}

// SendData sends an encrypted data packet through an established session.
func (t *TransportNode) SendData(sessionID SessionID, plaintext []byte, dest *net.UDPAddr) error {
	session := t.pipeline.GetSession(sessionID)
	if session == nil {
		return ErrSessionNotFound
	}

	seq := session.NextSendSeq()

	// Encrypt the payload
	aead, err := chacha20poly1305.New(session.SendKey[:])
	if err != nil {
		return fmt.Errorf("ztlp: create AEAD: %w", err)
	}

	// Use packet sequence as nonce (padded to 12 bytes, matching Rust)
	var nonceBytes [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonceBytes[4:12], seq)

	encrypted := aead.Seal(nil, nonceBytes[:], plaintext, nil)

	// Build data header
	hdr := NewDataHeader(sessionID, seq)

	// Compute HeaderAuthTag
	aad := hdr.AADBytes()
	hdr.HeaderAuthTag = ComputeHeaderAuthTag(&session.SendKey, aad)

	// Assemble packet
	pkt := hdr.Serialize()
	pkt = append(pkt, encrypted...)

	_, err = t.SendRaw(pkt, dest)
	return err
}

// RecvData receives and processes a packet through the pipeline.
// Returns the decrypted payload and sender address, or nil if the packet was dropped.
//
// Used by owners of an exclusive transport (RelayClient). Once sessions are
// registered on this transport, their data packets are queued by the shared
// reader and delivered in order from those queues; the handshake channel
// carries everything else (HELLO / HELLO_ACK / msg3, or data for a session
// without a queue).
//
// The wait loop selects over the handshake channel AND every session queue
// simultaneously, so a packet that lands in a queue after the initial
// non-blocking drain is still received (PR #202 review race: a packet
// delivered between the drain and the handshake wait used to be missed).
func (t *TransportNode) RecvData(ctx context.Context) ([]byte, *net.UDPAddr, error) {
	for {
		// Drain any queued session packets first (non-blocking).
		if pkt, sid, ok := t.popAnyQueued(); ok {
			plaintext, addr, err := t.decryptRouted(pkt.data, pkt.addr, sid)
			if err != nil {
				return nil, addr, err
			}
			if plaintext != nil {
				return plaintext, addr, nil
			}
			// Undecryptable: continue with the next packet.
			continue
		}

		// Nothing queued right now. Wait for the next datagram — but
		// select over the handshake channel AND every current session
		// queue, so a packet delivered to a queue after this point is
		// still received (no missed-packet race).
		if pkt, sid, ok := t.waitAnyPacket(ctx); ok {
			plaintext, addr, err := t.decryptRouted(pkt.data, pkt.addr, sid)
			if err != nil {
				return nil, addr, err
			}
			if plaintext != nil {
				return plaintext, addr, nil
			}
			continue
		}

		// waitAnyPacket returned via ctx/readDone — surface it.
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		return nil, nil, errors.New("ztlp: transport closed")
	}
}

// waitAnyPacket blocks until any session queue or the handshake channel
// delivers a packet, or the context is done / transport closes. The sid is
// the session the packet was routed for (zero for handshake-channel packets).
func (t *TransportNode) waitAnyPacket(ctx context.Context) (*routedPacket, SessionID, bool) {
	for {
		// Snapshot current queues (they can change as sessions register).
		t.queuesMu.Lock()
		queues := make([]chan *routedPacket, 0, len(t.queues))
		sids := make([]SessionID, 0, len(t.queues))
		for sid, q := range t.queues {
			queues = append(queues, q)
			sids = append(sids, sid)
		}
		t.queuesMu.Unlock()

		// Build a select over handshakeCh + all queues + ctx + readDone.
		select {
		case pkt := <-t.handshakeCh:
			return pkt, SessionID{}, true
		case <-ctx.Done():
			return nil, SessionID{}, false
		case <-t.readDone:
			return nil, SessionID{}, false
		default:
		}

		// Non-blocking pass over queues (they may have gotten packets
		// between the snapshot and now).
		for i, q := range queues {
			select {
			case pkt := <-q:
				if pkt != nil {
					return pkt, sids[i], true
				}
			default:
			}
		}

		// Block on whichever channel fires first.
		if len(queues) == 0 {
			select {
			case pkt := <-t.handshakeCh:
				return pkt, SessionID{}, true
			case <-ctx.Done():
				return nil, SessionID{}, false
			case <-t.readDone:
				return nil, SessionID{}, false
			}
		}

		// Select over handshakeCh and the first queue; loop re-snapshots.
		select {
		case pkt := <-t.handshakeCh:
			return pkt, SessionID{}, true
		case pkt := <-queues[0]:
			if pkt != nil {
				return pkt, sids[0], true
			}
		case <-ctx.Done():
			return nil, SessionID{}, false
		case <-t.readDone:
			return nil, SessionID{}, false
		}
	}
}


// popAnyQueued pops one packet from any non-empty session queue.
func (t *TransportNode) popAnyQueued() (*routedPacket, SessionID, bool) {
	t.queuesMu.Lock()
	sids := make([]SessionID, 0, len(t.queues))
	for sid := range t.queues {
		sids = append(sids, sid)
	}
	t.queuesMu.Unlock()

	for _, sid := range sids {
		q := t.queueFor(sid)
		select {
		case pkt := <-q:
			if pkt != nil {
				return pkt, sid, true
			}
		default:
		}
	}
	return nil, SessionID{}, false
}

// decryptRouted runs admission + AEAD decryption for one routed packet.
// Returns (nil, addr, nil) when the packet is dropped or undecryptable.
func (t *TransportNode) decryptRouted(data []byte, addr *net.UDPAddr, sid SessionID) ([]byte, *net.UDPAddr, error) {
	hdr, err := ParseDataHeader(data)
	if err != nil || hdr.SessionID != sid {
		return nil, addr, nil
	}

	session := t.pipeline.GetSession(hdr.SessionID)
	if session == nil {
		return nil, addr, nil
	}

	encryptedPayload := data[DataHeaderSize:]
	if len(encryptedPayload) == 0 {
		return nil, addr, nil
	}

	aead, err := chacha20poly1305.New(session.RecvKey[:])
	if err != nil {
		return nil, addr, nil
	}

	var nonceBytes [chacha20poly1305.NonceSize]byte
	binary.BigEndian.PutUint64(nonceBytes[4:12], hdr.PacketSeq)

	plaintext, err := aead.Open(nil, nonceBytes[:], encryptedPayload, nil)
	if err != nil {
		return nil, addr, nil
	}
	return plaintext, addr, nil
}

// RecvDataForSession receives and decrypts data, but only returns packets
// belonging to the specified session. This prevents session mixing when
// multiple Clients share a Listener (SEC-109).
//
// Packets come from this session's dedicated queue, filled by the shared
// socket reader: a packet for another session is never consumed and
// discarded here (PR #202 review: the previous per-client RecvRaw loop
// turned wrong-client delivery into silent packet loss).
//
// Returns (nil, nil) if the context expires without receiving a matching packet.
func (t *TransportNode) RecvDataForSession(ctx context.Context, sessionID SessionID) ([]byte, *net.UDPAddr, error) {
	q := t.queueFor(sessionID)
	if q == nil {
		return nil, nil, fmt.Errorf("ztlp: no receive queue for session %s", sessionID)
	}

	for {
		select {
		case <-ctx.Done():
			return nil, nil, ctx.Err()

		case pkt, ok := <-q:
			if !ok {
				return nil, nil, errors.New("ztlp: session queue closed")
			}
			if pkt == nil {
				continue
			}
			plaintext, addr, err := t.decryptRouted(pkt.data, pkt.addr, sessionID)
			if err != nil {
				return nil, addr, err
			}
			if plaintext == nil {
				continue // dropped or undecryptable — wait for the next packet
			}
			return plaintext, addr, nil
		}
	}
}

// SetReadDeadline sets the read deadline on the underlying connection.
// Kept for API compatibility (the Client handshake path uses it as a coarse
// bound). The shared reader does not depend on it: cancellation is handled
// per-waiter through context, so a cancel-only RecvContext never blocks in
// a shared socket read (PR #202 review).
func (t *TransportNode) SetReadDeadline(deadline time.Time) error {
	return t.conn.SetReadDeadline(deadline)
}