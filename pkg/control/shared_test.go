package control

import (
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestDefaultWagSocket(t *testing.T) {
	if os.Getenv("WAG_TEST_PRINT_SOCKET") == "1" {
		os.Stdout.WriteString("socket=" + DefaultWagSocket + "\n")
		return
	}

	tests := []struct {
		name, env, expected string
	}{
		{"unset", "", "/tmp/wag.sock"},
		{"overridden", "/run/wag/wag.sock", "/run/wag/wag.sock"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cmd := exec.Command(os.Args[0], "-test.run=^TestDefaultWagSocket$")

			for _, e := range os.Environ() {
				if !strings.HasPrefix(e, "WAG_SOCKET=") {
					cmd.Env = append(cmd.Env, e)
				}
			}
			cmd.Env = append(cmd.Env, "WAG_TEST_PRINT_SOCKET=1")
			if tt.env != "" {
				cmd.Env = append(cmd.Env, "WAG_SOCKET="+tt.env)
			}

			out, err := cmd.Output()
			if err != nil {
				t.Fatal("could not run the test binary: ", err)
			}

			var got string
			for _, line := range strings.Split(string(out), "\n") {
				if value, ok := strings.CutPrefix(line, "socket="); ok {
					got = value
				}
			}

			if got != tt.expected {
				t.Fatalf("default socket should be %q, was %q", tt.expected, got)
			}
		})
	}
}
