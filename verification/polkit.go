// Package verification obtains fresh, session-local user verification via polkit.
package verification

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

const ActionID = "io.github.psanford.tpm-fido.verify"

// Verify never receives the password or fingerprint. The desktop authentication
// agent and the system's PAM configuration perform verification. The installed
// policy deliberately uses auth_self, not auth_self_keep, on every invocation.
func Verify(ctx context.Context, _ string) error {
	stat, err := os.ReadFile("/proc/self/stat")
	if err != nil {
		return err
	}
	// The process name can contain spaces or parentheses. Field 22 is starttime.
	end := strings.LastIndexByte(string(stat), ')')
	if end < 0 {
		return fmt.Errorf("invalid process identity")
	}
	fields := strings.Fields(string(stat)[end+1:])
	if len(fields) < 20 {
		return fmt.Errorf("invalid process identity")
	}
	start, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return err
	}
	subject := fmt.Sprintf("%d,%d,%d", os.Getpid(), start, os.Getuid())
	// An administrator may override action defaults with a permissive rule.
	// A noninteractive grant cannot establish a fresh verification gesture.
	probe := exec.CommandContext(ctx, "pkcheck", "--action-id", ActionID, "--process", subject)
	if err := probe.Run(); err == nil {
		return fmt.Errorf("polkit granted passkey access without authentication; require auth_self without caching")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, "pkcheck", verificationArgs(subject)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("user verification denied or unavailable: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	return ctx.Err()
}

func verificationArgs(subject string) []string {
	// Unprivileged callers may not supply authorization details, including
	// polkit.message. Use the installed policy's prompt without any overrides.
	return []string{"--action-id", ActionID, "--process", subject, "--allow-user-interaction"}
}
