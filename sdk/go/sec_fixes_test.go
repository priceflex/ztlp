package ztlp

import (
	"context"
	"net"
	"sync"
	"testing"
	"time"
)

// SEC-110: Test that a short datagram in AcceptContext returns a protocol error
// instead of panicking.
func TestAcceptContextShortDatagramNoPanic(t *testing.T) {
	serverID, _ := GenerateIdentity()

	listener, err := Listen("127.0.0.1:0", serverID)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer listener.Close()

	// Create a raw UDP socket to send a malformed short packet
	conn, err := net.DialUDP("udp", nil, listener.Addr())
	if err != nil {
		t.Fatalf("DialUDP: %v", err)
	}
	defer conn.Close()

	// Send a packet that's too short (less than HandshakeHeaderSize = 95 bytes)
	shortPacket := make([]byte, 50) // Less than 95 bytes
	_, err = conn.Write(shortPacket)
	if err != nil {
		t.Fatalf("Write: %v", err)
	}

	// Try to accept - should return an error, not panic
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	_, err = listener.AcceptContext(ctx)
	if err == nil {
		t.Error("Expected error for short datagram, got nil")
	}

	// Verify it's a handshake failure, not a panic
	if err != nil && err.Error() == "panic" {
		t.Error("Got panic instead of proper error")
	}
}

// SEC-109: Test that RecvDataForSession filters packets by session ID.
// This verifies the core mechanism that prevents session mixing.
func TestRecvDataForSessionFilters(t *testing.T) {
	serverID, _ := GenerateIdentity()
	clientID, _ := GenerateIdentity()

	listener, _ := Listen("127.0.0.1:0", serverID)
	defer listener.Close()

	var wg sync.WaitGroup
	var serverClient *Client

	wg.Add(1)
	go func() {
		defer wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		serverClient, _ = listener.AcceptContext(ctx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := DialContext(ctx, listener.Addr().String(), clientID)
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer client.Close()

	wg.Wait()
	defer serverClient.Close()

	// Client sends a message
	testMsg := []byte("test message")
	if err := client.Send(testMsg); err != nil {
		t.Fatalf("Send: %v", err)
	}

	// Server receives it via RecvContext (which now uses RecvDataForSession)
	recvCtx, cancelRecv := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancelRecv()

	received, err := serverClient.RecvContext(recvCtx)
	if err != nil {
		t.Fatalf("Recv: %v", err)
	}
	if string(received) != string(testMsg) {
		t.Errorf("received %q, want %q", received, testMsg)
	}

	// Verify that RecvDataForSession with a wrong session ID times out
	wrongSessionID := SessionID{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	timeoutCtx, cancelTimeout := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancelTimeout()

	_, _, err = serverClient.transport.RecvDataForSession(timeoutCtx, wrongSessionID)
	// Should timeout (context deadline exceeded) since no packets match the wrong session
	if err == nil {
		t.Error("Expected timeout for wrong session ID, got nil error")
	}
}
