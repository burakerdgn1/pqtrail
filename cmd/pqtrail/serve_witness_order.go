package main

import (
	"context"
	"time"
)

// witnessWait is how long one request waits for the witness, with its time in
// the queue.
const witnessWait = 10 * time.Second

// witnessOrder runs one witness request of this process at a time, from reading
// the log checkpoint to the witness's answer. A witness refuses a checkpoint
// that is older than the newest it has seen, so a request must not be overtaken
// by one for a longer log.
type witnessOrder chan struct{}

func newWitnessOrder() witnessOrder { return make(witnessOrder, 1) }

func (o witnessOrder) do(ctx context.Context, f func() error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case o <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-o }()
	return f()
}
