//go:build scenario

package scenario

import (
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// faultProxy is the proxy that injects failures between Edge and one neighbour (spec, "Testing
// Decisions"). It relays TCP in this process, so the TLS of both ends passes through it unchanged,
// and a scenario selects its fault while Edge runs (Edge ADR 0002).
type faultProxy struct {
	port      int
	neighbour string

	mu       sync.Mutex
	listener net.Listener
	fault    fault
	delay    time.Duration
	open     map[net.Conn]bool
}

// fault is what a faultProxy does to the traffic between Edge and the neighbour.
type fault int

const (
	// relays passes every byte on at once.
	relays fault = iota
	// answersLate holds back every piece of what the neighbour sends, its TLS handshake included, by
	// the proxy's delay.
	answersLate
	// answersNothing accepts a connection and passes no byte on, in either direction.
	answersNothing
	// refusesConnections accepts no connection and closes those that are open.
	refusesConnections
)

// startFaultProxy starts a proxy to the neighbour that listens on port in this process.
func startFaultProxy(t *testing.T, port int) *faultProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "0.0.0.0:0") // the container connects through the host gateway
	if err != nil {
		t.Fatal(err)
	}
	p := &faultProxy{
		port:      listener.Addr().(*net.TCPAddr).Port,
		neighbour: net.JoinHostPort("127.0.0.1", fmt.Sprint(port)),
		listener:  listener,
		open:      map[net.Conn]bool{},
	}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go p.relay(conn)
		}
	}()
	t.Cleanup(func() { p.inject(refusesConnections, 0) })
	return p
}

// inject selects the proxy's fault. delay is how late answersLate makes the neighbour's bytes.
func (p *faultProxy) inject(f fault, delay time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fault, p.delay = f, delay
	if f == refusesConnections {
		p.listener.Close()
		for conn := range p.open {
			conn.Close()
		}
	}
}

// relay connects one connection of Edge to the neighbour and passes the bytes of both until either
// end closes.
func (p *faultProxy) relay(fromEdge net.Conn) {
	toNeighbour, err := net.Dial("tcp", p.neighbour)
	if err != nil {
		fromEdge.Close()
		return
	}
	p.mu.Lock()
	p.open[fromEdge], p.open[toNeighbour] = true, true
	refused := p.fault == refusesConnections
	p.mu.Unlock()
	closeBoth := func() {
		fromEdge.Close()
		toNeighbour.Close()
		p.mu.Lock()
		delete(p.open, fromEdge)
		delete(p.open, toNeighbour)
		p.mu.Unlock()
	}
	if refused {
		closeBoth()
		return
	}
	go func() {
		p.pass(toNeighbour, fromEdge, false)
		closeBoth()
	}()
	p.pass(fromEdge, toNeighbour, true)
	closeBoth()
}

// pass copies from one end to the other as the proxy's fault allows.
func (p *faultProxy) pass(to, from net.Conn, fromNeighbour bool) {
	buffer := make([]byte, 32<<10)
	for {
		n, err := from.Read(buffer)
		if n > 0 {
			p.mu.Lock()
			selected, delay := p.fault, p.delay
			p.mu.Unlock()
			switch {
			case selected == answersNothing:
				continue
			case selected == answersLate && fromNeighbour:
				time.Sleep(delay)
			}
			if _, err := to.Write(buffer[:n]); err != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}
