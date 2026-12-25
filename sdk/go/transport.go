package ztlp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

// routedPacket is one datagram delivered by the shared socket reader.
type routedPacket struct {
	data []byte
	addr *net.UDPAddr
	sid  SessionID // actual session ID for fallback routing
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
	// queueClosed guards against send-on-closed-channel races.
	queueClosed bool
	queuesMu    sync.Mutex
	queues      map[SessionID]chan *routedPacket

	// pending holds packets received before their session queue is registered.
	// Bounded to prevent memory growth from abandoned sessions.
	pendingMu    sync.Mutex
	pending      map[SessionID][]*routedPacket
	pendingLimit int

	// sessionSetChanged signals waitAnyPacket when the session set changes
	// (register/remove). Closed and replaced to wake all waiters.
	sessionSetChanged chan struct{}
	sessionSetMu      sync.Mutex

	// handshakeCh carries datagrams that are not routable session data —
	// handshake messages (HELLO / HELLO_ACK / msg3) or data for a session
	// with no queue. Capacity 1: at most one handshake is in flight per
	// transport in practice (Listener.AcceptContext serializes handshakes;
	// a Client handshakes alone on its own transport).
	handshakeCh chan *routedPacket

	// unclaimed holds packets consumed by waitAnyPacket's temporary
	// multiplexer helpers but not returned to the caller. Every such
	// packet is preserved here so it is not lost when the temporary
	// multiplexer's doneCh closes (PR #202 review: preserve consumed
	// packets). waitAnyPacket drains it non-blocking before waiting on
	// the shared queues again.
	unclaimedMu sync.Mutex
	unclaimed   chan muxResult

	// deadlineNotified is closed when the shared reader observes a read
	// deadline timeout, so waitHandshake / RecvRaw can surface it
	// (PR #202 review: propagate read-deadline expiry without
	// terminating the reader). Replaced with a fresh channel after each
	// notification; capacity 1, non-blocking send from readLoop.
	deadlineMu       sync.Mutex
	deadlineNotified chan struct{}

	// currentReadDeadline mirrors the deadline passed to SetReadDeadline
	// (the only public path that changes it) so waitHandshake can detect
	// stale deadline notifications from a previous deadline generation
	// (PR #202 Greptile P1). Guarded by deadlineMu.
	currentReadDeadline time.Time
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
		conn:              conn,
		addr:              addr,
		pipeline:          NewPipeline(),
		readDone:          make(chan struct{}),
		queues:            make(map[SessionID]chan *routedPacket),
		pending:           make(map[SessionID][]*routedPacket),
		pendingLimit:      1024, // max 1024 pending packets total
		sessionSetChanged: make(chan struct{}),
		handshakeCh:       make(chan *routedPacket, 1),
		deadlineNotified:  make(chan struct{}, 1),
	}
	t.unclaimed = make(chan muxResult, 64)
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
			// Distinguish timeout (recoverable) from socket close (fatal).
			// A read deadline (SetReadDeadline) must NOT permanently stop the
			// shared reader (PR #202 review #6/#8): continue reading so
			// reception resumes once the deadline is cleared or extended.
			// Sleep briefly on timeout to avoid a busy loop while the
			// expired deadline remains set.
			if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
				// PR #202 review: notify receive waiters (waitHandshake /
				// RecvRaw) that the read deadline expired, so a caller
				// using the public socket-deadline API is not silently
				// retried forever. Non-blocking: one pending notification
				// is enough; the reader stays alive (deadline may be
				// cleared/extended, restoring reception).
				t.deadlineMu.Lock()
				select {
				case t.deadlineNotified <- struct{}{}:
				default:
				}
				t.deadlineMu.Unlock()
				time.Sleep(time.Millisecond)
				continue
			}
			return // socket closed or fatal read error
		}
		data := make([]byte, n)
		copy(data, buf[:n])

		// Route admitted data packets whose session has a registered queue
		// to that queue. Pipeline admission runs HERE (once per packet, at
		// receipt) so a packet is never consumed twice by two receivers.
		//
		// Packets for a session WITHOUT a queue yet (e.g. the first data
		// packet arriving before AcceptContext registers the queue) are
		// staged in a bounded pending buffer and drained into the queue at
		// registration (PR #202 review #4/#7: first requests must not
		// vanish). Packets for sessions the pipeline never admitted fall
		// through to the handshake channel.
		//
		// NOTE: Only route DATA packets (HdrLen=DataHdrLen). Handshake
		// packets (HdrLen=HandshakeHdrLen) must go to handshakeCh even
		// though the pipeline admits HELLO/HELLO_ACK (PR #202 review:
		// handshake messages were being misrouted to the pending buffer).
		if t.pipeline.Process(data) == AdmissionPass {
			isHandshake, err := DetectPacketType(data)
			if err == nil && !isHandshake {
				// This is a data packet: try to route it.
				if hdr, err := ParseDataHeader(data); err == nil {
					pkt := &routedPacket{data: data, addr: addr, sid: hdr.SessionID}

					// Try to route to session queue under lock. Lookup and
					// non-blocking send happen under queuesMu so a concurrent
					// unregister/close cannot race us into send-on-closed-channel
					// (PR #202 review #1/#9).
					t.queuesMu.Lock()
					if q, ok := t.queues[hdr.SessionID]; ok && !t.queueClosed {
						select {
						case q <- pkt:
							t.queuesMu.Unlock()
							continue
						default:
							// Queue full: drop this session's packet only.
							t.queuesMu.Unlock()
							continue
						}
					}
					// No queue yet: stage in pending buffer while holding
					// queuesMu, so registration cannot drain between the check
					// and the stage (PR #202 review: stranded-packet race).
					// Do NOT also offer to handshakeCh: a subsequent
					// AcceptContext would consume this data packet as a
					// handshake message.
					t.stagePendingPacket(hdr.SessionID, pkt)
					t.queuesMu.Unlock()
					continue
				}
			}
		}

		// Not routed: offer to a handshake / RecvData waiter (HELLO /
		// HELLO_ACK / msg3, or data for an unadmitted session).
		// Only offer handshake packets to handshakeCh; data packets for
		// unadmitted sessions are staged in the pending buffer above
		// (PR #202 review: stale datagram poisoning handshakeCh).
		isHandshake, err := DetectPacketType(data)
		if err == nil && !isHandshake {
			// This is a data packet that failed admission or routing; drop it.
			continue
		}

		pkt := &routedPacket{data: data, addr: addr}
		select {
		case t.handshakeCh <- pkt:
		default:
			// No waiter: the datagram is not ours to keep.
		}
	}
}

// stagePendingPacket buffers a packet received before its session queue is
// registered. Bounded to prevent memory exhaustion from abandoned sessions.
func (t *TransportNode) stagePendingPacket(sid SessionID, pkt *routedPacket) {
	t.pendingMu.Lock()
	defer t.pendingMu.Unlock()

	// Check total limit
	total := 0
	for _, pkts := range t.pending {
		total += len(pkts)
	}
	if total >= t.pendingLimit {
		return // drop oldest to make room? No, just drop
	}

	if t.pending[sid] == nil {
		t.pending[sid] = make([]*routedPacket, 0, 4)
	}
	t.pending[sid] = append(t.pending[sid], pkt)
}

// drainPendingForSession moves all pending packets for a session into its
// newly registered queue. Called by registerSessionQueue.
func (t *TransportNode) drainPendingForSession(sid SessionID, q chan *routedPacket) {
	t.pendingMu.Lock()
	pkts := t.pending[sid]
	delete(t.pending, sid)
	t.pendingMu.Unlock()

	// Send to queue (non-blocking, queue has depth 256)
	for _, pkt := range pkts {
		select {
		case q <- pkt:
		default:
			// Queue full: drop (shouldn't happen with depth 256)
		}
	}
}

// queueFor returns the queue for a session, or nil if none is registered.
func (t *TransportNode) queueFor(sid SessionID) chan *routedPacket {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()
	if t.queueClosed {
		return nil
	}
	return t.queues[sid]
}

// registerSessionQueue creates the per-session packet queue. Called when a
// session is registered in the pipeline (handshake completion, either side).
// Returns an error if the transport has been closed (listener closed during
// handshake completion, PR #202 review #7 minor).
func (t *TransportNode) registerSessionQueue(sid SessionID) error {
	t.queuesMu.Lock()
	defer t.queuesMu.Unlock()

	if t.queueClosed {
		return errors.New("ztlp: transport closed")
	}

	if _, ok := t.queues[sid]; !ok {
		q := make(chan *routedPacket, sessionQueueDepth)
		t.queues[sid] = q

		// Drain any pending packets that arrived before queue registration
		t.drainPendingForSession(sid, q)

		// Signal session set change to wake waitAnyPacket
		t.sessionSetMu.Lock()
		close(t.sessionSetChanged)
		t.sessionSetChanged = make(chan struct{})
		t.sessionSetMu.Unlock()
	}
	return nil
}

// unregisterSessionQueue removes and closes the per-session packet queue.
func (t *TransportNode) unregisterSessionQueue(sid SessionID) {
	t.queuesMu.Lock()
	if q, ok := t.queues[sid]; ok {
		delete(t.queues, sid)
		close(q)
	}
	t.queuesMu.Unlock()

	// Signal session set change to wake waitAnyPacket
	t.sessionSetMu.Lock()
	close(t.sessionSetChanged)
	t.sessionSetChanged = make(chan struct{})
	t.sessionSetMu.Unlock()

	// Remove any pending packets for this session
	t.pendingMu.Lock()
	delete(t.pending, sid)
	t.pendingMu.Unlock()
}

// closeAllSessionQueues closes every session queue (listener shutdown), so
// blocked RecvDataForSession calls wake with a clean error.
func (t *TransportNode) closeAllSessionQueues() {
	t.queuesMu.Lock()
	t.queueClosed = true // mark closed so registerSessionQueue rejects
	for sid, q := range t.queues {
		close(q)
		delete(t.queues, sid)
	}
	t.queuesMu.Unlock()

	// Clear all pending packets
	t.pendingMu.Lock()
	t.pending = make(map[SessionID][]*routedPacket)
	t.pendingMu.Unlock()

	// Signal session set change to wake waitAnyPacket
	t.sessionSetMu.Lock()
	close(t.sessionSetChanged)
	t.sessionSetChanged = make(chan struct{})
	t.sessionSetMu.Unlock()
}

// waitHandshake waits for the next datagram offered by the shared reader
// (a handshake message, or data no session queue claimed).
//
// PR #202 review: also surfaces read-deadline expiry from the shared
// reader (deadlineNotified) so callers using the public SetReadDeadline
// API get a timeout error instead of an indefinite silent retry. The
// notification is consumed once and replaced with a fresh signal, so
// reception resumes if the deadline is cleared or extended.
func (t *TransportNode) waitHandshake(ctx context.Context) (*routedPacket, error) {
	for {
		select {
		case pkt := <-t.handshakeCh:
			return pkt, nil
		case <-t.deadlineNotified:
			// Consume the notification and re-arm so the next deadline
			// expiry can be observed (the reader stays alive).
			t.deadlineMu.Lock()
			t.deadlineNotified = make(chan struct{}, 1)
			t.deadlineMu.Unlock()
			// PR #202 Greptile P1: verify the CURRENT read deadline is
			// still expired before surfacing the timeout. If
			// SetReadDeadline cleared/extended/changed the deadline
			// between the notification and this wakeup, the
			// notification is stale (from the previous deadline
			// generation) — loop and keep waiting instead of
			// returning a spurious os.ErrDeadlineExceeded.
			if dl, ok := t.readDeadlineExceededNow(); ok && !dl {
				// Deadline changed but no longer expired: stale
				// notification. Continue waiting.
				continue
			}
			return nil, os.ErrDeadlineExceeded
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-t.readDone:
			return nil, errors.New("ztlp: transport closed")
		}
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
func (t *TransportNode) RegisterSession(session *SessionState) error {
	t.pipeline.RegisterSession(session)
	return t.registerSessionQueue(session.SessionID)
}

// RemoveSession removes a session from the pipeline and closes its queue.
func (t *TransportNode) RemoveSession(sessionID SessionID) {
	t.pipeline.RemoveSession(sessionID)
	t.unregisterSessionQueue(sessionID)
}

// Close closes the transport and stops the shared reader.
func (t *TransportNode) Close() error {
	t.mu.Lock()
	if t.closed {
		t.mu.Unlock()
		return nil
	}
	t.closed = true

	// Close all session queues so blocked receivers wake (PR #202 #5/#13)
	t.closeAllSessionQueues()

	t.mu.Unlock()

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
// the session the packet was routed for.
//
// PR #202 review #2/#10/#12: waits on EVERY queue in the snapshot (not just
// queues[0]) and wakes when the session set changes (register/remove), so
// packets arriving in any queue — including queues created after this call
// started — always wake the receiver.
func (t *TransportNode) waitAnyPacket(ctx context.Context) (*routedPacket, SessionID, bool) {
	for {
		// First, drain any unclaimed packets that were preserved when
		// previous multiplexer invocations closed their helpers early
		// (PR #202 review #6: preserve every packet consumed by the
		// temporary multiplexer).
		t.unclaimedMu.Lock()
		select {
		case res := <-t.unclaimed:
			t.unclaimedMu.Unlock()
			if res.pkt != nil {
				return res.pkt, res.sid, true
			}
			continue // nil packet: skip and try next
		default:
			t.unclaimedMu.Unlock()
		}

		// PR #202 review #5: snapshot the queue set and its change
		// signal atomically under queuesMu, matching the lock order
		// used by session registration, so a session registering
		// between the two snapshots cannot leave this receiver waiting
		// with an old queue set and the new, open notification channel.
		t.queuesMu.Lock()
		queues := make([]chan *routedPacket, 0, len(t.queues))
		sids := make([]SessionID, 0, len(t.queues))
		for sid, q := range t.queues {
			queues = append(queues, q)
			sids = append(sids, sid)
		}
		sessionSetChanged := t.sessionSetChanged
		t.queuesMu.Unlock()

		// Non-blocking pass over handshakeCh first.
		select {
		case pkt := <-t.handshakeCh:
			// Preserve the packet's session ID for fallback routing
			// (PR #202 review #3/#11).
			return pkt, pkt.sid, true
		default:
		}

		// Non-blocking pass over all queues.
		for i, q := range queues {
			select {
			case pkt := <-q:
				if pkt != nil {
					return pkt, sids[i], true
				}
			default:
			}
		}

		// Block until any channel fires. Build the select cases for all
		// snapshot queues plus handshakeCh, ctx, readDone, and the
		// session-set signal.
		if len(queues) == 0 {
			select {
			case pkt := <-t.handshakeCh:
				return pkt, pkt.sid, true
			case <-ctx.Done():
				return nil, SessionID{}, false
			case <-t.readDone:
				return nil, SessionID{}, false
			case <-sessionSetChanged:
				// Session set changed: re-snapshot and retry.
				continue
			}
		}

		// Select over handshakeCh + every queue + ctx + readDone + session-set.
		// Since Go select cases must be static, fan the queues in via a
		// temporary multiplexer channel driven by short-lived goroutines
		// that exit when doneCh closes.
		mux := make(chan muxResult, len(queues)+1)
		doneCh := make(chan struct{})
		var wg sync.WaitGroup

		for i, q := range queues {
			wg.Add(1)
			go func(i int, q chan *routedPacket) {
				defer wg.Done()
				select {
				case pkt := <-q:
					select {
					case mux <- muxResult{pkt: pkt, sid: sids[i]}:
					case <-doneCh:
						// Helper consumed a packet but the multiplexer is
						// closing: preserve it in transport-owned storage so
						// it is not lost (PR #202 review #6).
						t.unclaimedMu.Lock()
						select {
						case t.unclaimed <- muxResult{pkt: pkt, sid: sids[i]}:
						default:
						}
						t.unclaimedMu.Unlock()
					}
				case <-doneCh:
				}
			}(i, q)
		}

		// helper to drain the mux channel and preserve any remaining results
		preserveMux := func() {
			close(doneCh)
			wg.Wait()
			close(mux)
			for res := range mux {
				if res.pkt != nil {
					t.unclaimedMu.Lock()
					select {
					case t.unclaimed <- res:
					default:
					}
					t.unclaimedMu.Unlock()
				}
			}
		}

		select {
		case pkt := <-t.handshakeCh:
			preserveMux()
			return pkt, pkt.sid, true
		case <-ctx.Done():
			preserveMux()
			return nil, SessionID{}, false
		case <-t.readDone:
			preserveMux()
			return nil, SessionID{}, false
		case <-sessionSetChanged:
			preserveMux()
			// Session set changed: re-snapshot and retry.
			continue
		case res := <-mux:
			preserveMux()
			if res.pkt != nil {
				return res.pkt, res.sid, true
			}
			// nil packet from a closed queue: keep waiting.
			continue
		}
	}
}

// muxResult carries one queue delivery from the waitAnyPacket multiplexer.
type muxResult struct {
	pkt *routedPacket
	sid SessionID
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

		case <-t.readDone:
			// Transport closed: return error so receivers don't hang (PR #202 #5/#13)
			return nil, nil, errors.New("ztlp: transport closed")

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

// readDeadlineExceededNow reports whether the socket's CURRENT read
// deadline has expired (PR #202 Greptile P1: guard against stale
// deadline notifications from a previous deadline generation).
// Returns (true, true)  → deadline is set AND has expired.
// Returns (false, true) → deadline is set but NOT expired (stale notification).
// Returns (false, false) → deadline is zero (cleared) or query failed
//                           (treat as "still expired" to avoid false negatives).
func (t *TransportNode) readDeadlineExceededNow() (expired, ok bool) {
	if t.conn == nil {
		return false, false
	}
	// Track the deadline set via SetReadDeadline (the only public path
	// that changes it) and compare against the monotonic clock.
	t.deadlineMu.Lock()
	dl := t.currentReadDeadline
	t.deadlineMu.Unlock()
	if dl.IsZero() {
		// No deadline: any notification is stale.
		return false, true
	}
	return !time.Now().Before(dl), true
}

// SetReadDeadline sets the read deadline on the underlying connection.
// Kept for API compatibility (the Client handshake path uses it as a coarse
// bound). The shared reader does not depend on it: cancellation is handled
// per-waiter through context, so a cancel-only RecvContext never blocks in
// a shared socket read (PR #202 review).
//
// PR #202 Greptile P1: when the deadline changes (cleared, extended, or
// shortened), any queued deadline-timeout notification from a PREVIOUS
// deadline generation is stale — the next RecvRaw / waitHandshake would
// otherwise fail immediately with os.ErrDeadlineExceeded even though the
// new deadline has not expired. Drop any pending notification under
// deadlineMu so only notifications produced after this call can wake
// waiters. Safe against the reader: readLoop sends under the same mutex
// after its blocking ReadFromUDP returns, so a notification queued before
// the lock is taken is from the previous generation and is correctly
// discarded; a notification sent after is from the current deadline.
func (t *TransportNode) SetReadDeadline(deadline time.Time) error {
	err := t.conn.SetReadDeadline(deadline)
	if err == nil {
		t.deadlineMu.Lock()
		t.currentReadDeadline = deadline
		select {
		case <-t.deadlineNotified:
			// Discard stale notification from a previous deadline.
		default:
		}
		t.deadlineMu.Unlock()
	}
	return err
}
