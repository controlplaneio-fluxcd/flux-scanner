// Copyright 2026 Stefan Prodan.
// SPDX-License-Identifier: AGPL-3.0

package sbomcmd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/controlplaneio-fluxcd/flux-scanner/internal/scanner"
)

// failure is an error with the exit code that the command ends with.
type failure struct {
	code scanner.ExitCode
	err  error
}

// Error returns the text of the error.
func (f *failure) Error() string { return f.err.Error() }

// Unwrap returns the error without its code.
func (f *failure) Unwrap() error { return f.err }

// failf returns an error with an exit code.
func failf(code scanner.ExitCode, format string, args ...any) error {
	return &failure{code: code, err: fmt.Errorf(format, args...)}
}

// exitCode returns the exit code of an error. An error that has none is
// a failure of the command itself.
func exitCode(err error) scanner.ExitCode {
	var f *failure
	if errors.As(err, &f) {
		return f.code
	}
	return scanner.ExitInternal
}

// expired says whether the context ended because the deadline of the
// command passed, and not because of a signal.
func expired(ctx context.Context) bool {
	return ctx.Err() != nil && errors.Is(context.Cause(ctx), context.DeadlineExceeded)
}

// interrupted returns the error of a step, or what ended the command when
// the step failed because the context ended. An interrupted Java lookup
// reports its last error alongside the reason the command ended.
func interrupted(ctx context.Context, opts options, step string, err error) error {
	if ctx.Err() != nil && exitCode(err) == scanner.ExitJavaLookupFailed {
		step += ": " + err.Error()
	}
	switch {
	case ctx.Err() == nil:
		return err
	case expired(ctx):
		return failf(scanner.ExitDeadlineExceeded, "the deadline of %s passed while %s", opts.deadline, step)
	default:
		return failf(scanner.ExitTerminated, "terminated by a signal while %s", step)
	}
}

// report writes how the command ended to the termination message path
// and to the standard error, and returns the exit code.
func (c *command) report(path string, code scanner.ExitCode, text string) scanner.ExitCode {
	// The error of a registry can repeat what it was sent.
	data := terminationMessage(code, redact(text, c.secrets))
	// The standard error has nowhere to report its own failure to.
	_, _ = fmt.Fprintln(c.stderr, string(data))
	if err := os.WriteFile(path, data, 0o644); err != nil {
		_, _ = fmt.Fprintf(c.stderr, "failed to write the termination message: %v\n", err)
	}
	return code
}

// minSecretLength is the length from which a credential value is taken
// out of a message. A shorter one is part of too many words.
const minSecretLength = 4

// redacted is what stands for a credential value in a message.
const redacted = "***"

// redact returns text with every credential value in it replaced. A
// value shorter than minSecretLength is left in the text, a known limit:
// replacing it wherever its few characters occur would make the message
// unreadable and show the value by the pattern of the replacements.
func redact(text string, secrets []string) string {
	// The longest goes first: one value can be the start of another.
	secrets = slices.Clone(secrets)
	slices.SortFunc(secrets, func(a, b string) int { return len(b) - len(a) })
	for _, secret := range secrets {
		if len(secret) >= minSecretLength {
			text = strings.ReplaceAll(text, secret, redacted)
		}
	}
	return text
}

// terminationMessage returns the termination message as JSON, with its
// text cut so that the kubelet does not cut the JSON.
func terminationMessage(code scanner.ExitCode, text string) []byte {
	message := scanner.TerminationMessage{Code: code, Reason: code.Reason(), Message: text}
	for {
		data, err := json.Marshal(message)
		if err == nil && len(data) < scanner.MaxTerminationMessageSize {
			return data
		}
		// The start of a long error says which step failed and its end
		// says why, so the middle goes.
		text := message.Message
		head, tail := len(text)/2, len(text)/4
		message.Message = strings.ToValidUTF8(text[:head], "") + " ... " + strings.ToValidUTF8(text[len(text)-tail:], "")
	}
}
