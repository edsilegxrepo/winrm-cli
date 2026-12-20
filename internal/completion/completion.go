// Package completion provides embedded shell completion scripts for bash, zsh,
// and fish covering all winrm-cli subcommands, common flags, and enum values.
//
// Objectives:
//   - Keep completion generation zero-dependency and offline by storing static
//     shell templates directly in the binary.
//
// Core components:
//   - Generate: normalizes the shell name and returns the matching script.
//   - bashScript / zshScript / fishScript: shell-specific completion definitions
//     verified against registered CLI flags by internal/cli parity tests.
//
// Data flow:
//
//	shell name (bash|zsh|fish)
//	  -> Generate normalizes (TrimSpace + ToLower)
//	  -> returns embedded script string or error for unsupported shells.
package completion

import (
	"fmt"
	"strings"
)

// --- Public API ---

// Generate returns a shell completion script for bash, zsh, or fish.
func Generate(shell string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return bashScript, nil
	case "zsh":
		return zshScript, nil
	case "fish":
		return fishScript, nil
	default:
		return "", fmt.Errorf("unsupported shell %q (valid: bash, zsh, fish)", shell)
	}
}

// --- Embedded Shell Templates ---

// bashScript defines programmable completion for bash via `complete -F`.
const bashScript = `_winrm_cli_completions() {
    local cur prev
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"

    local subcmds="exec check script upload download gencert encrypt-secret completion version help"
    local common_flags="--config --host --port --https --require-https --auth --username --password --password-env --master-key-file --master-key-env --ask-pass --encrypt --ntlm-min-key-bits --credssp-min-version --realm --ccache --krb-conf --spn --client-cert --client-key --cacert --insecure --tls-server-name --tls-min-version --timeout --op-timeout --cmd-timeout --locale --envelope-size --proxy --socks5 --retries --json --debug"

    if [[ ${COMP_CWORD} -eq 1 ]]; then
        COMPREPLY=( $(compgen -W "${subcmds} --version --help" -- "${cur}") )
        return 0
    fi

    case "${prev}" in
        --auth)
            COMPREPLY=( $(compgen -W "basic ntlm kerberos credssp cert" -- "${cur}") )
            return 0
            ;;
        --tls-min-version)
            COMPREPLY=( $(compgen -W "1.2 1.3" -- "${cur}") )
            return 0
            ;;
        --ntlm-min-key-bits)
            COMPREPLY=( $(compgen -W "0 40 56 128" -- "${cur}") )
            return 0
            ;;
        --credssp-min-version)
            COMPREPLY=( $(compgen -W "2 3 4 5" -- "${cur}") )
            return 0
            ;;
        --key-type)
            COMPREPLY=( $(compgen -W "ecdsa rsa" -- "${cur}") )
            return 0
            ;;
        --curve)
            COMPREPLY=( $(compgen -W "p256 p384 p521" -- "${cur}") )
            return 0
            ;;
        --rsa-bits)
            COMPREPLY=( $(compgen -W "2048 4096" -- "${cur}") )
            return 0
            ;;
    esac

    case "${COMP_WORDS[1]}" in
        completion)
            COMPREPLY=( $(compgen -W "bash zsh fish" -- "${cur}") )
            ;;
        gencert)
            COMPREPLY=( $(compgen -W "--key-type --curve --rsa-bits --cn --valid-for --out-cert --out-key --force" -- "${cur}") )
            ;;
        encrypt-secret)
            COMPREPLY=( $(compgen -W "--master-key-file --master-key-env --host --username --aad" -- "${cur}") )
            ;;
        exec)
            COMPREPLY=( $(compgen -W "${common_flags} --powershell --ps-file --script-root --script-sha256 --shell-id" -- "${cur}") )
            ;;
        script)
            COMPREPLY=( $(compgen -W "${common_flags} --script-root --script-sha256 --dry-run --shell-id" -- "${cur}") )
            ;;
        upload)
            COMPREPLY=( $(compgen -W "${common_flags} --local-root --max-transfer-mb --force" -- "${cur}") )
            ;;
        download)
            COMPREPLY=( $(compgen -W "${common_flags} --local-root --max-transfer-mb --download-concurrency --force" -- "${cur}") )
            ;;
        check)
            COMPREPLY=( $(compgen -W "${common_flags}" -- "${cur}") )
            ;;
    esac
}
complete -F _winrm_cli_completions winrm-cli
`

// zshScript defines zsh completion functions using `_arguments` and `_describe`.
const zshScript = `#compdef winrm-cli

_winrm_cli() {
    local -a subcmds common_args
    subcmds=(
        'exec:Execute a command or PowerShell script on a remote Windows host'
        'check:Run read-only DNS, TCP, TLS, and WinRM auth/shell diagnostics'
        'script:Execute a sanitized batch script over a single WinRM shell'
        'upload:Upload a local file over chunked PowerShell with SHA-256 verification'
        'download:Download a remote file over chunked PowerShell with SHA-256 verification'
        'gencert:Generate a self-signed X.509 client certificate and private key'
        'encrypt-secret:Encrypt a secret from stdin/TTY into v1:gcm format'
        'completion:Output shell completion script (bash, zsh, fish)'
        'version:Print winrm-cli version'
        'help:Show usage information'
        '--help:Show usage information'
        '--version:Print winrm-cli version'
    )

    common_args=(
        '--config[Strict 0600 JSON config file]:file:_files'
        '--host[Target hostname or IP]:host:'
        '--port[WinRM TCP port]:port:'
        '--https[Use HTTPS]'
        '--require-https[Fail validation unless --https is enabled]'
        '--auth[Auth mode]:mode:(basic ntlm kerberos credssp cert)'
        '--username[Account username]:user:'
        '--password[Plaintext password (discouraged)]:password:'
        '--password-env[Env var holding password]:env:'
        '--master-key-file[Path to secretprotector master key file]:file:_files'
        '--master-key-env[Env var holding secretprotector master key]:env:'
        '--ask-pass[Prompt interactively for password]'
        '--encrypt[Enable SOAP message encryption]'
        '--ntlm-min-key-bits[Minimum NTLM key bits]:bits:(0 40 56 128)'
        '--credssp-min-version[Minimum CredSSP version]:ver:(2 3 4 5)'
        '--realm[Kerberos realm]:realm:'
        '--ccache[Kerberos credential cache]:file:_files'
        '--krb-conf[Path to krb5.conf]:file:_files'
        '--spn[Kerberos SPN override]:spn:'
        '--client-cert[PEM client certificate]:file:_files'
        '--client-key[PEM client private key]:file:_files'
        '--cacert[PEM CA certificate bundle]:file:_files'
        '--insecure[Skip TLS verification]'
        '--tls-server-name[Override TLS SNI/hostname]:name:'
        '--tls-min-version[Minimum TLS version]:ver:(1.2 1.3)'
        '--timeout[HTTP response header timeout]:duration:'
        '--op-timeout[WS-Man operation timeout (ISO-8601)]:duration:'
        '--cmd-timeout[Overall command deadline]:duration:'
        '--locale[WS-Man locale]:locale:'
        '--envelope-size[Max SOAP envelope size in bytes]:bytes:'
        '--proxy[HTTP/HTTPS proxy URL]:url:'
        '--socks5[SOCKS5 proxy host:port]:hostport:'
        '--retries[Transient retry count (0-5)]:count:'
        '--json[Emit JSON output]'
        '--debug[Emit redacted debug logs]'
    )

    if (( CURRENT == 2 )); then
        _describe -t commands 'winrm-cli subcommands' subcmds
        return
    fi

    case "${words[2]}" in
        completion)
            _values 'shell' bash zsh fish
            ;;
        exec)
            _arguments "${common_args[@]}" \
                '--powershell[Wrap command with winrm.Powershell]' \
                '--ps-file[Sanitized local PowerShell script]:file:_files' \
                '--script-root[Allowed base directory]:dir:_files -/' \
                '--script-sha256[Expected SHA-256 hex digest]:sha256:' \
                '--shell-id[Reuse existing remote shell ID]:id:'
            ;;
        check)
            _arguments "${common_args[@]}"
            ;;
        script)
            _arguments "${common_args[@]}" \
                '--script-root[Allowed base directory]:dir:_files -/' \
                '--script-sha256[Expected SHA-256 hex digest]:sha256:' \
                '--dry-run[Preview sanitized commands without executing]' \
                '--shell-id[Reuse existing remote shell ID]:id:'
            ;;
        upload)
            _arguments "${common_args[@]}" \
                '--local-root[Allowed local base directory]:dir:_files -/' \
                '--max-transfer-mb[Maximum file size in MiB]:mb:' \
                '--force[Allow overwriting existing file]'
            ;;
        download)
            _arguments "${common_args[@]}" \
                '--local-root[Allowed local base directory]:dir:_files -/' \
                '--max-transfer-mb[Maximum file size in MiB]:mb:' \
                '--download-concurrency[Parallel shells for downloads >= 1 MiB]:n:' \
                '--force[Allow overwriting existing file]'
            ;;
        gencert)
            _arguments \
                '--key-type[Key algorithm]:type:(ecdsa rsa)' \
                '--curve[ECDSA curve]:curve:(p256 p384 p521)' \
                '--rsa-bits[RSA key size]:bits:(2048 4096)' \
                '--cn[Certificate Common Name]:cn:' \
                '--valid-for[Certificate validity duration]:duration:' \
                '--out-cert[Output certificate path]:file:_files' \
                '--out-key[Output private key path]:file:_files' \
                '--force[Allow overwriting existing files]'
            ;;
        encrypt-secret)
            _arguments \
                '--master-key-file[Path to secretprotector master key file]:file:_files' \
                '--master-key-env[Env var holding secretprotector master key]:env:' \
                '--host[Target hostname for canonical AAD]:host:' \
                '--username[Target username for canonical AAD]:user:' \
                '--aad[Explicit non-secret AAD override]:aad:'
            ;;
    esac
}

_winrm_cli "$@"
`

// fishScript defines fish completions scoped with `__fish_seen_subcommand_from`.
const fishScript = `# Fish completions for winrm-cli
complete -c winrm-cli -f

set -l subcmds exec check script upload download gencert encrypt-secret completion version help
set -l net_cmds exec check script upload download

complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a exec -d "Execute remote command"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a check -d "Run diagnostic probe"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a script -d "Run sanitized batch script"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a upload -d "Upload file via PowerShell"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a download -d "Download file via PowerShell"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a gencert -d "Generate client cert/key"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a encrypt-secret -d "Encrypt a secret into v1:gcm format"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a completion -d "Generate shell completion"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a version -d "Print version"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -a help -d "Show help"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -l help -d "Show help"
complete -c winrm-cli -n "not __fish_seen_subcommand_from $subcmds" -l version -d "Print version"

complete -c winrm-cli -n "__fish_seen_subcommand_from completion" -a "bash zsh fish"

complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l config -r -d "Strict 0600 JSON config file"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l host -d "Target hostname or IP"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l port -d "WinRM port"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l https -d "Use HTTPS"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l require-https -d "Require HTTPS transport"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l auth -xa "basic ntlm kerberos credssp cert"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l username -d "Account username"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l password -d "Plaintext password (discouraged)"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l password-env -d "Env var holding password"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l master-key-file -r -d "Path to secretprotector master key file"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l master-key-env -d "Env var holding secretprotector master key"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l ask-pass -d "Prompt interactively for password"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l encrypt -d "Enable SOAP message encryption"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l ntlm-min-key-bits -xa "0 40 56 128"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l credssp-min-version -xa "2 3 4 5"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l realm -d "Kerberos realm"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l ccache -r -d "Kerberos credential cache"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l krb-conf -r -d "Path to krb5.conf"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l spn -d "Kerberos SPN override"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l client-cert -r -d "PEM client certificate"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l client-key -r -d "PEM client private key"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l cacert -r -d "PEM CA certificate bundle"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l insecure -d "Skip TLS verification"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l tls-server-name -d "Override TLS SNI/hostname"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l tls-min-version -xa "1.2 1.3"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l timeout -d "HTTP response header timeout"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l op-timeout -d "WS-Man operation timeout"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l cmd-timeout -d "Overall command deadline"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l locale -d "WS-Man locale"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l envelope-size -d "Max SOAP envelope size"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l proxy -d "HTTP/HTTPS proxy URL"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l socks5 -d "SOCKS5 proxy host:port"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l retries -d "Transient retry count (0-5)"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l json -d "Emit JSON output"
complete -c winrm-cli -n "__fish_seen_subcommand_from $net_cmds" -l debug -d "Emit redacted debug logs"

complete -c winrm-cli -n "__fish_seen_subcommand_from exec" -l powershell -d "Wrap command via winrm.Powershell"
complete -c winrm-cli -n "__fish_seen_subcommand_from exec" -l ps-file -r -d "Local PowerShell script file"
complete -c winrm-cli -n "__fish_seen_subcommand_from exec script" -l script-root -r -d "Allowed base directory"
complete -c winrm-cli -n "__fish_seen_subcommand_from exec script" -l script-sha256 -d "Expected SHA-256 hex digest"
complete -c winrm-cli -n "__fish_seen_subcommand_from exec script" -l shell-id -d "Reuse existing remote shell ID"
complete -c winrm-cli -n "__fish_seen_subcommand_from script" -l dry-run -d "Preview sanitized commands"

complete -c winrm-cli -n "__fish_seen_subcommand_from upload download" -l local-root -r -d "Allowed local base directory"
complete -c winrm-cli -n "__fish_seen_subcommand_from upload download" -l max-transfer-mb -d "Maximum file size in MiB"
complete -c winrm-cli -n "__fish_seen_subcommand_from download" -l download-concurrency -d "Parallel shells for downloads >= 1 MiB"
complete -c winrm-cli -n "__fish_seen_subcommand_from upload download" -l force -d "Allow overwriting existing file"

complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l key-type -xa "ecdsa rsa"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l curve -xa "p256 p384 p521"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l rsa-bits -xa "2048 4096"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l cn -d "Certificate Common Name"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l valid-for -d "Certificate validity duration"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l out-cert -r -d "Output certificate path"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l out-key -r -d "Output private key path"
complete -c winrm-cli -n "__fish_seen_subcommand_from gencert" -l force -d "Allow overwriting existing files"

complete -c winrm-cli -n "__fish_seen_subcommand_from encrypt-secret" -l master-key-file -r -d "Path to secretprotector master key file"
complete -c winrm-cli -n "__fish_seen_subcommand_from encrypt-secret" -l master-key-env -d "Env var holding secretprotector master key"
complete -c winrm-cli -n "__fish_seen_subcommand_from encrypt-secret" -l host -d "Target hostname for canonical AAD"
complete -c winrm-cli -n "__fish_seen_subcommand_from encrypt-secret" -l username -d "Target username for canonical AAD"
complete -c winrm-cli -n "__fish_seen_subcommand_from encrypt-secret" -l aad -d "Explicit non-secret AAD override"
`
