package ztlp

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// SEC-110: Test that a short datagram in message 3 of AcceptContext returns
// a protocol error instead of panicking.
//
// PR #202 review: the previous version sent the short packet as the FIRST
// handshake message, which ParseHandshakeHeader already rejects — the test
// never reached the new third-message bounds check and would still pass if
// the SEC-110 fix were removed. This version completes a valid message 1
// exchange, receives message 2 (HELLO_ACK), then sends a short message 3.
func TestAcceptContextShortDatagramNoPanic(t *testing.T) {
	serverID, _ := GenerateIdentity()
	clientID, _ := GenerateIdentity()

	listener, err := Listen("127.0.0.1:0", serverID)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	// Create a raw UDP socket to act as the initiator
	conn, err := net.DialUDP("udp", nil, listener.Addr())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	// Build a valid HELLO (message 1) using the Noise handshake initiator
	hsCtx, err := NewHandshakeInitiator(clientID)
	if err != nil {
		t.Fatalf("NewHandshakeInitiator: %v", err)
	}
	msg1, err := hsCtx.WriteMessage(clientID.NodeID[:])
	if err != nil {
		t.Fatalf("WriteMessage msg1: %v", err)
	}
	pkt1 := BuildHandshakePacket(MsgTypeHello, clientID.NodeID, [16]byte{}, SessionID{}, 0, msg1, nil)
	if _, err := conn.Write(pkt1); err != nil {
		t.Fatalf("Write msg1: %v", err)
	}

	// Start the accept in the background so the responder can send HELLO_ACK
	// while we read it (AcceptContext blocks until msg3 arrives).
	acceptDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_, err := listener.AcceptContext(ctx)
		acceptDone <- err
	}()

	// Receive HELLO_ACK (message 2) from the listener
	ackBuf := make([]byte, MaxPacketSize)
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := conn.Read(ackBuf)
	if err != nil {
		t.Fatalf("Read HELLO_ACK: %v", err)
	}
	ackBuf = ackBuf[:n]

	// Verify it's a valid HELLO_ACK
	hdr2, err := ParseHandshakeHeader(ackBuf)
	if err != nil {
		t.Fatalf("ParseHandshakeHeader HELLO_ACK: %v", err)
	}
	if hdr2.MsgType != MsgTypeHelloAck {
		t.Fatalf("Expected HELLO_ACK, got %v", hdr2.MsgType)
	}

	// Now send a SHORT message 3 (less than HandshakeHeaderSize = 95 bytes).
	// This exercises the SEC-110 bounds check in AcceptContext.
	shortPacket := make([]byte, 50) // Less than 95 bytes
	if _, err := conn.Write(shortPacket); err != nil {
		t.Fatalf("Write short msg3: %v", err)
	}

	// The accept should return ErrHandshakeFailed, not panic.
	err = <-acceptDone
	if err == nil {
		t.Fatal("Expected error for short msg3 datagram, got nil")
	}
	if !errors.Is(err, ErrHandshakeFailed) {
		t.Errorf("Expected ErrHandshakeFailed, got: %v", err)
	}
}

// SEC-109: Test that RecvDataForSession filters packets by session ID and
// that two accepted clients on the same Listener each receive only their own
// packets (no cross-session delivery, no packet loss).
//
// PR #202 review: the previous version tested an idle-socket timeout, not
// session filtering — the only sent packet was already consumed by the first
// receive. This version creates two accepted clients, queues client B's
// packet before client A's, then receives through A's public RecvContext.
// Asserts A receives only A's plaintext and B can still receive B's packet.
func TestRecvDataForSessionFilters(t *testing.T) {
	serverID, _ := GenerateIdentity()
	clientID1, _ := GenerateIdentity()
	clientID2, _ := GenerateIdentity()

	listener, _ := Listen("127.0.0.1:0", serverID)
	defer listener.Close()

	var wg sync.WaitGroup
	var serverClient1, serverClient2 *Client
	var acceptErr1, acceptErr2 error

	// PR #202 review follow-up: stagger the accepts and dials. The transport's
	// handshakeCh is capacity-1; DialContext blocks until the full handshake
	// completes, so the accept must already be waiting when the dial starts —
	// but only ONE accept may be parked while a handshake is in flight, or the
	// other parked accept can consume the in-flight handshake's msg3. Start
	// each accept immediately before its dial so exactly one accept is active
	// per handshake.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var client1, client2 *Client
	var err1, err2 error
	var dialWg sync.WaitGroup

	// Client 1: start accept, then dial (accept is already waiting when HELLO arrives)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serverClient1, acceptErr1 = listener.AcceptContext(ctx)
	}()
	dialWg.Add(1)
	go func() {
		defer dialWg.Done()
		client1, err1 = DialContext(ctx, listener.Addr().String(), clientID1)
	}()
	dialWg.Wait()
	wg.Wait()
	if err1 != nil {
		t.Fatalf("Dial client1: %v", err1)
	}
	if acceptErr1 != nil {
		t.Fatalf("Accept client1: %v", acceptErr1)
	}
	if serverClient1 == nil {
		t.Fatal("server client1 is nil")
	}
	defer serverClient1.Close()
	defer client1.Close()

	// Client 2: start accept, then dial (same pattern, sequential after client 1)
	wg.Add(1)
	go func() {
		defer wg.Done()
		serverClient2, acceptErr2 = listener.AcceptContext(ctx)
	}()
	dialWg.Add(1)
	go func() {
		defer dialWg.Done()
		client2, err2 = DialContext(ctx, listener.Addr().String(), clientID2)
	}()
	dialWg.Wait()
	wg.Wait()
	if err2 != nil {
		t.Fatalf("Dial client2: %v", err2)
	}
	if acceptErr2 != nil {
		t.Fatalf("Accept client2: %v", acceptErr2)
	}
	if serverClient2 == nil {
		t.Fatal("server client2 is nil")
	}
	defer serverClient2.Close()
	defer client2.Close()

	// Client2 sends a message FIRST (queued before client1's message)
	testMsg2 := []byte("message from client2")
	if err := client2.Send(testMsg2); err != nil {
		t.Fatalf("Send client2: %v", err)
	}

	// Client1 sends a message SECOND
	testMsg1 := []byte("message from client1")
	if err := client1.Send(testMsg1); err != nil {
		t.Fatalf("Send client1: %v", err)
	}

	// Server client1 receives via RecvContext (which uses RecvDataForSession)
	recvCtx1, cancelRecv1 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRecv1()

	received1, err := serverClient1.RecvContext(recvCtx1)
	if err != nil {
		t.Fatalf("Recv serverClient1: %v", err)
	}
	if string(received1) != string(testMsg1) {
		t.Errorf("serverClient1 received %q, want %q", received1, testMsg1)
	}

	// Server client2 receives via RecvContext
	recvCtx2, cancelRecv2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRecv2()

	received2, err := serverClient2.RecvContext(recvCtx2)
	if err != nil {
		t.Fatalf("Recv serverClient2: %v", err)
	}
	if string(received2) != string(testMsg2) {
		t.Errorf("serverClient2 received %q, want %q", received2, testMsg2)
	}
}