package rootnet

import (
	"errors"
	"io"
	"net"
	"sync"
	"syscall"
	"time"
)

// Serve owns a datagram attachment, not a host-network listener. A failed link
// is terminal: the VM helper must end its VM, never replace it with NAT.
func (n *Network) Serve(link net.Conn) error {
	errorsOut := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() {
		b := make([]byte, n.options.settings.MTU+15)
		for {
			count, err := readDatagram(link, b)
			if err != nil {
				if n.ctx.Err() == nil {
					n.stats.linkReadFailed.Add(1)
				}
				errorsOut <- err
				return
			}
			n.Input(b[:count])
		}
	})
	wg.Go(func() {
		for {
			b := n.Output(n.ctx)
			if b == nil {
				errorsOut <- net.ErrClosed
				return
			}
			if err := n.writeFrame(link, b); err != nil {
				if n.ctx.Err() == nil {
					n.stats.linkWriteFailed.Add(1)
				}
				errorsOut <- err
				return
			}
		}
	})
	select {
	case <-n.ctx.Done():
	case err := <-errorsOut:
		_ = err
	}
	n.cancel()
	_ = link.Close()
	wg.Wait()
	return errors.New("isolated network attachment ended")
}

// Darwin can report ENOBUFS instead of waiting for datagram space. Keep the
// frame at the FIFO head and share the original deadline across attempts.
func (n *Network) writeFrame(link net.Conn, frame []byte) error {
	deadline := time.Now().Add(5 * time.Second)
	if err := link.SetWriteDeadline(deadline); err != nil {
		return err
	}
	for {
		written, err := link.Write(frame)
		if err == nil && written != len(frame) {
			return io.ErrShortWrite
		}
		if written != 0 || !errors.Is(err, syscall.ENOBUFS) {
			return err
		}
		n.stats.linkNoBuffer.Add(1)
		if !time.Now().Before(deadline) {
			return err
		}
		select {
		case <-n.ctx.Done():
			return n.ctx.Err()
		case <-time.After(time.Millisecond):
		}
	}
}
