package common

import (
	"context"
)

func Invoke[R any](ctx context.Context, fn func() (R, error), cb func()) (res R, err error) {
	type result struct {
		res R
		err error
	}
	resChan := make(chan result, 1)

	go func() {
		r, e := fn()
		resChan <- result{res: r, err: e}
	}()

	select {
	case <-ctx.Done():
		err = ctx.Err()
	case out := <-resChan:
		res, err = out.res, out.err
	}

	if err != nil && cb != nil {
		cb()
	}

	return res, err
}
