package engine

import (
	"context"
	"sync"

	"github.com/bonny939/trustproof/internal/door"
	"github.com/bonny939/trustproof/internal/policy"
)

// probe is one request to issue: an identity acting on a record through a door.
type probe struct {
	d   string
	id  policy.Identity
	op  policy.Operation
	r   *policy.Record
	rep *door.Reply
}

// gather issues every probe and fills in its reply. With target.concurrency > 1
// the requests run through a bounded worker pool; the door's rate limiter keeps
// the global request rate unchanged, so this shortens a large matrix without
// hitting the target any harder. Replies are written back into each probe in
// place, so the caller still processes them in a fixed, deterministic order.
// Sequential behaviour (concurrency 0 or 1) is preserved exactly.
func (x *runner) gather(ctx context.Context, probes []*probe) error {
	workers := x.p.Target.Concurrency
	// The agent (MCP) door keeps per-session JSON-RPC state that is not safe to
	// drive concurrently, so it always runs sequentially.
	if len(probes) > 0 && probes[0].d == "agent" {
		workers = 1
	}
	if workers < 2 || len(probes) < 2 {
		for _, p := range probes {
			rep, err := x.call(ctx, p.d, p.id, p.op, p.r)
			if err != nil {
				return err
			}
			p.rep = rep
		}
		return nil
	}
	if workers > len(probes) {
		workers = len(probes)
	}
	jobs := make(chan int)
	var wg sync.WaitGroup
	var once sync.Once
	var firstErr error
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				p := probes[i]
				rep, err := x.call(cctx, p.d, p.id, p.op, p.r)
				if err != nil {
					once.Do(func() { firstErr = err; cancel() })
					return
				}
				p.rep = rep
			}
		}()
	}
	for i := range probes {
		select {
		case jobs <- i:
		case <-cctx.Done():
		}
	}
	close(jobs)
	wg.Wait()
	if firstErr == nil {
		firstErr = ctx.Err() // cancelled before every request was handed out
	}
	return firstErr
}
