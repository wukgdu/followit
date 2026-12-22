package cli

import (
	"context"
	"errors"
	"io"

	"github.com/wukgdu/followit"
)

func runTraceStreamJSON(ctx context.Context, target string, opt followit.Options, out, stderr io.Writer) int {
	ch, err := followit.TraceStreamReliable(ctx, []string{target}, opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	enc := followit.NewNDJSONEncoder(out, "trace")
	failed := false
	for ev := range ch {
		if err := enc.EncodeTraceEvent(ev); err != nil {
			go func() {
				for range ch {
				}
			}()
			printError(stderr, "", err)
			return 1
		}
		if ev.Type == followit.EventTargetDone && ev.Err != nil &&
			!errors.Is(ev.Err, context.Canceled) && !errors.Is(ev.Err, context.DeadlineExceeded) {
			failed = true
			printError(stderr, target, ev.Err)
		}
	}
	if failed {
		return 1
	}
	return 0
}

func runMTRStreamJSON(ctx context.Context, target string, opt followit.MTROptions, out, stderr io.Writer) int {
	ch, err := followit.MTRStream(ctx, target, opt)
	if err != nil {
		printError(stderr, "", err)
		if errors.Is(err, followit.ErrInvalidArg) {
			return 2
		}
		return 1
	}
	enc := followit.NewNDJSONEncoder(out, "mtr")
	var streamErr error
	for snap := range ch {
		if err := enc.EncodeMTRSnapshot(snap); err != nil {
			go func() {
				for range ch {
				}
			}()
			printError(stderr, "", err)
			return 1
		}
		if snap != nil && snap.Done && snap.Err != nil &&
			!errors.Is(snap.Err, context.Canceled) && !errors.Is(snap.Err, context.DeadlineExceeded) {
			streamErr = snap.Err
		}
	}
	if streamErr != nil {
		printError(stderr, target, streamErr)
		return 1
	}
	return 0
}
