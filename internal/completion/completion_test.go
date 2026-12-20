package completion

import (
	"strings"
	"testing"
)

func TestGenerateAllShells(t *testing.T) {
	for _, tc := range []struct {
		shell string
		want  string
	}{
		{"bash", "complete -F _winrm_cli_completions winrm-cli"},
		{"zsh", "#compdef winrm-cli"},
		{"fish", "complete -c winrm-cli"},
	} {
		out, err := Generate(tc.shell)
		if err != nil {
			t.Fatalf("Generate(%q) error: %v", tc.shell, err)
		}
		if !strings.Contains(out, tc.want) {
			t.Fatalf("Generate(%q) missing %q", tc.shell, tc.want)
		}
		for _, sub := range []string{"exec", "check", "script", "upload", "download", "gencert", "encrypt-secret", "completion"} {
			if !strings.Contains(out, sub) {
				t.Fatalf("Generate(%q) missing subcommand %q", tc.shell, sub)
			}
		}
		for _, flag := range []string{"credssp-min-version", "ntlm-min-key-bits", "krb-conf", "socks5", "proxy", "retries", "local-root", "max-transfer-mb", "script-sha256", "master-key-file", "master-key-env"} {
			if !strings.Contains(out, flag) {
				t.Fatalf("Generate(%q) missing flag %q", tc.shell, flag)
			}
		}
	}

	if _, err := Generate("powershell"); err == nil {
		t.Fatal("expected error for unsupported shell")
	}
}
