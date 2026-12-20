// Package transfer implements integrity-verified, streaming file uploads and
// downloads over WinRM/WS-Man PowerShell sessions.
//
// Core components:
//   - Upload / Download: public entry points that confine local paths inside
//     Options.LocalRoot, enforce size limits, validate remote paths, and commit
//     destinations atomically only after SHA-256 verification succeeds.
//   - RawClient and winrm.Client adapters: stream raw binary bytes inside a
//     single persistent shell (single WS-Man Base64 encoding pass).
//   - Parallel range downloader (parallel.go): splits downloads at or above
//     minParallelDownloadBytes across concurrent RawClient range workers.
//
// Data flow:
//   - Upload hashes the verified local file first, opens a remote temp file
//     with FileMode::CreateNew, streams raw chunks over stdin, verifies remote
//     SHA-256 inside the same PowerShell session, and moves the temp file into
//     place (cleaning it up on any failure).
//   - Download emits a bounded ASCII "<size> <sha256>\n" header followed by raw
//     bytes over stdout (or range slices for large files), streams into a 0600
//     scoped temp file, verifies SHA-256 in constant time, and renames
//     atomically into the destination.
package transfer

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Constants & Dynamic Chunk Sizing ---

const (
	// DefaultMaxTransferMB is the default max file size for streaming PowerShell transfers.
	DefaultMaxTransferMB = 10
	// HardMaxTransferMB caps --max-transfer-mb so WS-Man isn't abused for huge binaries.
	HardMaxTransferMB = 100
	// MinRawChunkBytes floors dynamic chunk sizing so small envelopes still make progress.
	MinRawChunkBytes = 4 * 1024
	// RawChunkBytes is the fallback raw chunk size when EnvelopeSize is unset.
	RawChunkBytes = 64 * 1024
	// MaxRawChunkBytes caps dynamic chunk sizing for large WS-Man envelopes (e.g. 512000).
	MaxRawChunkBytes = 256 * 1024
	// soapEnvelopeOverhead reserves space for WS-Man XML framing and Base64 padding slack.
	soapEnvelopeOverhead = 16 * 1024
	// streamBufferBytes is the buffer size passed to .NET Stream.CopyTo and Go download reads.
	streamBufferBytes = 128 * 1024
)

// ChunkSizeForEnvelope computes a safe raw chunk size (rounded down to 1 KiB) for
// raw binary stdin streaming within envelopeSize (single WS-Man Base64 pass = 4/3x).
func ChunkSizeForEnvelope(envelopeSize int) int {
	if envelopeSize <= 0 {
		return RawChunkBytes
	}
	budget := envelopeSize - soapEnvelopeOverhead
	if budget <= MinRawChunkBytes*2 {
		return MinRawChunkBytes
	}
	// Multiply by 3/4 to invert Base64's 4/3 expansion, then align down to 1 KiB.
	chunk := (budget * 3 / 4 / 1024) * 1024
	return min(max(chunk, MinRawChunkBytes), MaxRawChunkBytes)
}

// --- Public Types & Option Validation ---

// ProgressFunc receives transfer progress updates (transferred bytes, total bytes).
type ProgressFunc func(done, total int64)

// Result summarizes a completed upload or download transfer.
type Result struct {
	Direction  string `json:"direction"`
	LocalPath  string `json:"local_path"`
	RemotePath string `json:"remote_path"`
	Bytes      int64  `json:"bytes"`
	SHA256     string `json:"sha256"`
	Verified   bool   `json:"verified"`
	ErrorCode  string `json:"error_code,omitempty"`
	DurationMS int64  `json:"duration_ms"`
}

// Options configures a streaming PowerShell file transfer.
type Options struct {
	LocalRoot     string
	MaxTransferMB int
	EnvelopeSize  int
	Concurrency   int
	Force         bool
	Retries       int
	Logger        *slog.Logger
	Progress      ProgressFunc
	RawClient     *transport.RawClient
	NewRawClient  func() (*transport.RawClient, error)
}

// ValidateMaxTransferMB validates the --max-transfer-mb value (0 defaults to DefaultMaxTransferMB).
func ValidateMaxTransferMB(mb int) error {
	if mb == 0 {
		return nil
	}
	if mb < 1 || mb > HardMaxTransferMB {
		return fmt.Errorf("--max-transfer-mb must be between 1 and %d, got %d", HardMaxTransferMB, mb)
	}
	return nil
}

// maxBytes validates MaxTransferMB and converts the effective limit (in MiB) to bytes.
func (o Options) maxBytes() (int64, error) {
	if err := ValidateMaxTransferMB(o.MaxTransferMB); err != nil {
		return 0, err
	}
	mb := o.MaxTransferMB
	if mb == 0 {
		mb = DefaultMaxTransferMB
	}
	return int64(mb) * 1024 * 1024, nil
}

// ValidateRemotePath rejects empty paths, NULs, CR/LF, and ASCII control characters.
func ValidateRemotePath(p string) error {
	if strings.TrimSpace(p) == "" {
		return errors.New("remote path must not be empty")
	}
	for idx, r := range p {
		if r < 0x20 || r == 0x7F {
			return fmt.Errorf("remote path contains disallowed control character U+%04X at offset %d", r, idx)
		}
	}
	return nil
}

// psUTF8Literal returns a PowerShell expression that reconstructs s from UTF-8 Base64,
// guaranteeing arbitrary paths can never break out of quotes or inject script code.
func psUTF8Literal(s string) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(s))
	return fmt.Sprintf("[System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('%s'))", b64)
}

// --- Shared Shell Helpers ---

// openShellWithRetry opens a winrm.Shell with transient-error retries and backoff.
func openShellWithRetry(ctx context.Context, client *winrm.Client, retries int, logger *slog.Logger) (*winrm.Shell, error) {
	var shell *winrm.Shell
	err := transport.DoWithRetry(ctx, retries, 250*time.Millisecond, logger, "transfer_create_shell", func() error {
		var serr error
		shell, serr = client.CreateShell()
		return serr
	})
	if err != nil {
		return nil, fmt.Errorf("create shell: %w", err)
	}
	return shell, nil
}

// --- Upload Pipeline ---

// Upload transfers a local regular file (confined inside opts.LocalRoot) to remotePath
// as raw binary bytes over a single persistent PowerShell stdin stream (single WS-Man Base64),
// verifies SHA-256 inside the same session, and atomically moves the temp file into place.
func Upload(ctx context.Context, client *winrm.Client, localPath, remotePath string, opts Options) (Result, error) {
	start := time.Now()
	maxBytes, err := opts.maxBytes()
	if err != nil {
		return Result{}, err
	}
	if err := ValidateRemotePath(remotePath); err != nil {
		return Result{}, err
	}

	evalRoot, relPath, err := fsutil.ConfinePath(opts.LocalRoot, localPath, "local")
	if err != nil {
		return Result{}, err
	}
	root, err := os.OpenRoot(evalRoot)
	if err != nil {
		return Result{}, fmt.Errorf("open local root %q: %w", evalRoot, err)
	}
	defer func() { _ = root.Close() }()

	f, expectedSize, err := openVerifiedLocalSource(root, relPath, localPath, maxBytes)
	if err != nil {
		return Result{}, err
	}
	defer func() { _ = f.Close() }()

	localSHA, err := hashFileSHA256(f, expectedSize, maxBytes, localPath)
	if err != nil {
		return Result{}, err
	}

	chunkSize := ChunkSizeForEnvelope(opts.EnvelopeSize)
	pathExpr := psUTF8Literal(remotePath)

	// Dispatch to the direct RawClient path when available so sends stay synchronous
	// with full HTTP status visibility; otherwise fall back to the winrm.Client shell path.
	if opts.RawClient != nil {
		err = uploadWithRawClient(ctx, opts.RawClient, f, pathExpr, remotePath, localPath, localSHA, expectedSize, maxBytes, chunkSize, opts)
	} else {
		err = uploadWithShellClient(ctx, client, f, pathExpr, remotePath, localPath, localSHA, expectedSize, maxBytes, chunkSize, opts)
	}
	if err != nil {
		if errors.Is(err, io.ErrShortWrite) {
			return Result{}, fmt.Errorf("%w (hint: upstream winrm masked the shell/Send HTTP status; check network/auth or retry)", err)
		}
		return Result{}, err
	}

	return Result{
		Direction:  "upload",
		LocalPath:  filepath.Join(evalRoot, relPath),
		RemotePath: remotePath,
		Bytes:      expectedSize,
		SHA256:     localSHA,
		Verified:   true,
		ErrorCode:  "ok",
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// uploadWithShellClient executes Upload over a winrm.Shell, retrying transient
// failures and io.ErrShortWrite (which upstream winrm can emit when Send fails).
func uploadWithShellClient(ctx context.Context, client *winrm.Client, f *os.File, pathExpr, remotePath, localPath, localSHA string, expectedSize, maxBytes int64, chunkSize int, opts Options) error {
	shell, err := openShellWithRetry(ctx, client, opts.Retries, opts.Logger)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := shell.Close(); cerr != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to close remote transfer shell", "err", transport.RedactSecrets(cerr.Error()))
		}
	}()

	retryable := func(rerr error) bool {
		return transport.IsTransientError(rerr) || errors.Is(rerr, io.ErrShortWrite)
	}
	return transport.DoWithRetryIf(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, "transfer_upload_stream", retryable, func() error {
		// Rewind the local source and generate a fresh temp suffix on every attempt.
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return fmt.Errorf("rewind local file %q: %w", localPath, serr)
		}
		suffix, serr := fsutil.RandomHex8()
		if serr != nil {
			return serr
		}
		psScript := buildUploadScript(pathExpr, psUTF8Literal(remotePath+".winrm-tmp-"+suffix), localSHA, opts.Force)
		return streamUploadOnce(ctx, shell, psScript, f, expectedSize, maxBytes, chunkSize, opts.Progress)
	})
}

// remoteErrMessage formats a non-zero remote exit code using stderr, falling back to stdout.
func remoteErrMessage(exitCode int, stderr, stdout string) error {
	msg := strings.TrimSpace(stderr)
	if msg == "" {
		msg = strings.TrimSpace(stdout)
	}
	return fmt.Errorf("remote PowerShell exited %d: %s", exitCode, msg)
}

// uploadWithRawClient executes Upload over a RawClient shell with transient retries.
func uploadWithRawClient(ctx context.Context, rc *transport.RawClient, f *os.File, pathExpr, remotePath, localPath, localSHA string, expectedSize, maxBytes int64, chunkSize int, opts Options) error {
	shellID, err := openRawShellWithRetry(ctx, rc, opts, "transfer_create_shell")
	if err != nil {
		return err
	}
	defer func() {
		if cerr := rc.DeleteShell(shellID); cerr != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to close remote transfer shell", "err", transport.RedactSecrets(cerr.Error()))
		}
	}()

	return transport.DoWithRetry(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, "transfer_upload_stream", func() error {
		if _, serr := f.Seek(0, io.SeekStart); serr != nil {
			return fmt.Errorf("rewind local file %q: %w", localPath, serr)
		}
		suffix, serr := fsutil.RandomHex8()
		if serr != nil {
			return serr
		}
		psScript := buildUploadScript(pathExpr, psUTF8Literal(remotePath+".winrm-tmp-"+suffix), localSHA, opts.Force)
		return streamUploadRawOnce(ctx, rc, shellID, psScript, f, expectedSize, maxBytes, chunkSize, opts.Progress)
	})
}

// buildUploadScript returns a PowerShell script that validates the destination
// (exit 5 if directory, exit 3 if exists without force), streams stdin into a
// CreateNew temp file, checks SHA-256, and atomically moves it into place
// (removing the temp file and exiting 7 on any error). Both paths are passed as
// Base64 UTF-8 expressions from psUTF8Literal to prevent quote injection.
func buildUploadScript(pathExpr, tmpExpr, expectedSHA string, force bool) string {
	return fmt.Sprintf(
		"$ErrorActionPreference='Stop';$p=%s;$t=%s;"+
			"if(Test-Path -LiteralPath $p -PathType Container){Write-Error 'destination is a directory';exit 5};"+
			"if(-not $%t -and (Test-Path -LiteralPath $p -PathType Leaf)){Write-Error 'destination already exists';exit 3};"+
			"$fs=[System.IO.File]::Open($t,[System.IO.FileMode]::CreateNew,[System.IO.FileAccess]::Write);"+
			"$in=[Console]::OpenStandardInput();"+
			"try{"+
			"$in.CopyTo($fs,%d);"+
			"$fs.Close();$fs=$null;"+
			"$h=(Get-FileHash -LiteralPath $t -Algorithm SHA256).Hash.ToLowerInvariant();"+
			"if($h -ne '%s'){throw \"SHA-256 verification failed: remote=$h\"};"+
			"Move-Item -LiteralPath $t -Destination $p -Force:$%t;Write-Output $h"+
			"}catch{"+
			"if($null -ne $fs){$fs.Close()};"+
			"Remove-Item -LiteralPath $t -Force -ErrorAction SilentlyContinue;"+
			"Write-Error $_.Exception.Message;exit 7"+
			"}",
		pathExpr, tmpExpr, force, streamBufferBytes, expectedSHA, force,
	)
}

// streamUploadRawOnce runs a single upload attempt over RawClient, sending raw
// stdin chunks synchronously with EOF signaling before polling Receive until done.
func streamUploadRawOnce(ctx context.Context, rc *transport.RawClient, shellID, psScript string, f *os.File, expectedSize, maxBytes int64, chunkSize int, progress ProgressFunc) error {
	encoded := winrm.Powershell(psScript)
	if encoded == "" {
		return errors.New("failed to encode PowerShell upload command")
	}
	cmdID, err := rc.Execute(shellID, encoded)
	if err != nil {
		return err
	}

	// Send raw binary chunks synchronously with zero background Receive calls competing
	// on single-connection transports (NTLM sets MaxConnsPerHost = 1).
	buf := make([]byte, chunkSize)
	var (
		sent    int64
		sentEOF bool
	)
	for {
		if ctx.Err() != nil {
			_ = rc.Signal(shellID, cmdID)
			return ctx.Err()
		}
		n, rerr := f.Read(buf)
		isEOF := errors.Is(rerr, io.EOF)
		if n > 0 {
			sent += int64(n)
			if sent > maxBytes {
				_ = rc.Signal(shellID, cmdID)
				return fmt.Errorf("local file exceeds limit of %d bytes", maxBytes)
			}
			sendEnd := isEOF && sent == expectedSize
			if serr := rc.Send(shellID, cmdID, buf[:n], sendEnd); serr != nil {
				// If PowerShell already exited (e.g. exit 3 destination exists), surface its stderr.
				outBuf := &cappedBuffer{max: 4096}
				errBuf := &cappedBuffer{max: 64 * 1024}
				if done, code, rerr := rc.Receive(shellID, cmdID, outBuf, errBuf); rerr == nil && done && code != 0 {
					return remoteErrMessage(code, errBuf.buf.String(), outBuf.buf.String())
				}
				_ = rc.Signal(shellID, cmdID)
				return serr
			}
			if sendEnd {
				sentEOF = true
			}
			if progress != nil {
				progress(sent, expectedSize)
			}
		}
		if rerr != nil {
			if isEOF {
				break
			}
			_ = rc.Signal(shellID, cmdID)
			return fmt.Errorf("read local file: %w", rerr)
		}
	}
	if sent != expectedSize {
		_ = rc.Signal(shellID, cmdID)
		return fmt.Errorf("local file changed during upload (expected %d bytes, read %d)", expectedSize, sent)
	}
	// File size may be an exact multiple of chunkSize (or 0 bytes), requiring an explicit empty EOF Send.
	if !sentEOF {
		if serr := rc.Send(shellID, cmdID, nil, true); serr != nil {
			_ = rc.Signal(shellID, cmdID)
			return serr
		}
	}

	outBuf := &cappedBuffer{max: 64 * 1024}
	errBuf := &cappedBuffer{max: 64 * 1024}
	for {
		if ctx.Err() != nil {
			_ = rc.Signal(shellID, cmdID)
			return ctx.Err()
		}
		done, exitCode, rerr := rc.Receive(shellID, cmdID, outBuf, errBuf)
		if rerr != nil {
			// WS-Man OperationTimeout is normal while waiting for PowerShell to hash and move the file.
			if strings.Contains(rerr.Error(), "OperationTimeout") {
				continue
			}
			return rerr
		}
		if done {
			if exitCode != 0 {
				return remoteErrMessage(exitCode, errBuf.buf.String(), outBuf.buf.String())
			}
			return nil
		}
	}
}

// streamUploadOnce runs a single upload attempt over a winrm.Shell by feeding
// chunked file reads through an io.Pipe into transport.RunOnShellStdinStrict.
// Producer errors close the pipe and cancel streamCtx so the shell call unwinds.
func streamUploadOnce(ctx context.Context, shell *winrm.Shell, psScript string, f *os.File, expectedSize, maxBytes int64, chunkSize int, progress ProgressFunc) error {
	encoded := winrm.Powershell(psScript)
	if encoded == "" {
		return errors.New("failed to encode PowerShell upload command")
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	var (
		wg       sync.WaitGroup
		writeErr error
	)
	wg.Go(func() {
		buf := make([]byte, chunkSize)
		var sent int64
		for {
			n, rerr := f.Read(buf)
			if n > 0 {
				sent += int64(n)
				if sent > maxBytes {
					writeErr = fmt.Errorf("local file exceeds limit of %d bytes", maxBytes)
					_ = pw.CloseWithError(writeErr)
					cancel()
					return
				}
				if _, werr := pw.Write(buf[:n]); werr != nil {
					if !errors.Is(werr, io.ErrClosedPipe) {
						writeErr = werr
					}
					return
				}
				if progress != nil {
					progress(sent, expectedSize)
				}
			}
			if rerr != nil {
				if errors.Is(rerr, io.EOF) {
					break
				}
				writeErr = fmt.Errorf("read local file: %w", rerr)
				_ = pw.CloseWithError(writeErr)
				cancel()
				return
			}
		}
		if sent != expectedSize {
			writeErr = fmt.Errorf("local file changed during upload (expected %d bytes, read %d)", expectedSize, sent)
			_ = pw.CloseWithError(writeErr)
			cancel()
			return
		}
		_ = pw.Close()
	})

	outBuf := &cappedBuffer{max: 64 * 1024}
	errBuf := &cappedBuffer{max: 64 * 1024}
	code, runErr := transport.RunOnShellStdinStrict(streamCtx, shell, encoded, nil, pr, outBuf, errBuf)
	_ = pr.Close()
	wg.Wait()

	if writeErr != nil {
		return writeErr
	}
	if runErr != nil {
		return runErr
	}
	if code != 0 {
		msg := strings.TrimSpace(errBuf.buf.String())
		if msg == "" {
			msg = strings.TrimSpace(outBuf.buf.String())
		}
		return fmt.Errorf("remote PowerShell exited %d: %s", code, msg)
	}
	return nil
}

// --- Download Pipeline ---

// Download fetches remotePath using a single persistent PowerShell process that emits a
// one-line ASCII metadata header followed by raw binary bytes over stdout (single WS-Man Base64),
// streams into a 0600 temp file inside opts.LocalRoot, and commits atomically after SHA-256 verification.
func Download(ctx context.Context, client *winrm.Client, remotePath, localPath string, opts Options) (Result, error) {
	start := time.Now()
	maxBytes, err := opts.maxBytes()
	if err != nil {
		return Result{}, err
	}
	if err := ValidateRemotePath(remotePath); err != nil {
		return Result{}, err
	}

	evalRoot, relPath, err := fsutil.ConfinePath(opts.LocalRoot, localPath, "local")
	if err != nil {
		return Result{}, err
	}
	root, err := os.OpenRoot(evalRoot)
	if err != nil {
		return Result{}, fmt.Errorf("open local root %q: %w", evalRoot, err)
	}
	defer func() { _ = root.Close() }()

	if err := checkLocalDest(root, relPath, localPath, opts.Force); err != nil {
		return Result{}, err
	}

	pathExpr := psUTF8Literal(remotePath)
	useParallelCapable := opts.Concurrency > 1 && opts.NewRawClient != nil
	if useParallelCapable {
		if err := ValidateDownloadConcurrency(opts.Concurrency); err != nil {
			return Result{}, err
		}
	}

	var (
		written  int64
		localSHA string
	)
	if opts.RawClient != nil {
		// Single shell emits metadata + streams immediately when < 1 MiB,
		// avoiding a duplicate metadata shell for small downloads.
		parallelThreshold := int64(-1)
		psScript := buildDownloadScript(pathExpr, maxBytes)
		if useParallelCapable {
			parallelThreshold = minParallelDownloadBytes
			psScript = buildMetaOrSmallScript(pathExpr, maxBytes, minParallelDownloadBytes)
		}
		written, localSHA, err = downloadWithRawClient(ctx, opts.RawClient, root, relPath, localPath, psScript, maxBytes, parallelThreshold, opts)
		if up, ok := errors.AsType[*errUseParallel](err); ok {
			written, localSHA, err = downloadParallel(ctx, root, relPath, localPath, pathExpr, up.size, up.sha, maxBytes, opts.Concurrency, opts)
		}
	} else if useParallelCapable {
		metaRC, merr := opts.NewRawClient()
		if merr != nil {
			return Result{}, merr
		}
		psScript := buildMetaOrSmallScript(pathExpr, maxBytes, minParallelDownloadBytes)
		written, localSHA, err = downloadWithRawClient(ctx, metaRC, root, relPath, localPath, psScript, maxBytes, minParallelDownloadBytes, opts)
		if up, ok := errors.AsType[*errUseParallel](err); ok {
			written, localSHA, err = downloadParallel(ctx, root, relPath, localPath, pathExpr, up.size, up.sha, maxBytes, opts.Concurrency, opts)
		}
	} else {
		psScript := buildDownloadScript(pathExpr, maxBytes)
		written, localSHA, err = downloadWithShellClient(ctx, client, root, relPath, localPath, psScript, maxBytes, opts)
	}
	if err != nil {
		return Result{}, err
	}

	return Result{
		Direction:  "download",
		LocalPath:  filepath.Join(evalRoot, relPath),
		RemotePath: remotePath,
		Bytes:      written,
		SHA256:     localSHA,
		Verified:   true,
		ErrorCode:  "ok",
		DurationMS: time.Since(start).Milliseconds(),
	}, nil
}

// buildDownloadScript returns a PowerShell script that validates the source file
// (exit 4 if missing, exit 5 if over maxBytes), writes an ASCII "<len> <sha256>\n"
// metadata line, and copies raw binary file bytes directly to stdout.
func buildDownloadScript(pathExpr string, maxBytes int64) string {
	return fmt.Sprintf(
		"$ErrorActionPreference='Stop';$p=%s;"+
			"if(-not (Test-Path -LiteralPath $p -PathType Leaf)){Write-Error 'remote file not found';exit 4};"+
			"$len=(Get-Item -LiteralPath $p).Length;"+
			"if($len -gt %d){Write-Error \"remote file size $len exceeds limit of %d bytes\";exit 5};"+
			"$h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant();"+
			"$out=[Console]::OpenStandardOutput();"+
			"$hdr=[System.Text.Encoding]::ASCII.GetBytes(\"$len $h`n\");$out.Write($hdr,0,$hdr.Length);"+
			"$fs=[System.IO.File]::OpenRead($p);"+
			"try{$fs.CopyTo($out,%d)}finally{$fs.Close();$out.Flush()}",
		pathExpr, maxBytes, maxBytes, streamBufferBytes,
	)
}

// downloadWithShellClient streams a remote file over a winrm.Shell into a 0600
// scoped temp file, retrying transient errors before atomically renaming into place.
func downloadWithShellClient(ctx context.Context, client *winrm.Client, root *os.Root, relPath, localPath, psScript string, maxBytes int64, opts Options) (int64, string, error) {
	shell, err := openShellWithRetry(ctx, client, opts.Retries, opts.Logger)
	if err != nil {
		return 0, "", err
	}
	defer func() {
		if cerr := shell.Close(); cerr != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to close remote transfer shell", "err", transport.RedactSecrets(cerr.Error()))
		}
	}()

	var (
		written  int64
		localSHA string
	)
	err = fsutil.StreamAtomicScoped(root, relPath, 0o600, opts.Force, func(dst *os.File) error {
		return transport.DoWithRetry(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, "transfer_download_stream", func() error {
			if serr := dst.Truncate(0); serr != nil {
				return serr
			}
			if _, serr := dst.Seek(0, io.SeekStart); serr != nil {
				return serr
			}
			written = 0
			localSHA = ""
			w, sha, rerr := streamDownloadOnce(ctx, shell, psScript, dst, maxBytes, opts.Progress)
			if rerr != nil {
				return rerr
			}
			written = w
			localSHA = sha
			return checkLocalDest(root, relPath, localPath, opts.Force)
		})
	})
	return written, localSHA, err
}

// downloadWithRawClient streams a remote file over a RawClient shell into a 0600
// scoped temp file, logging poll efficiency stats and retrying transient errors.
func downloadWithRawClient(ctx context.Context, rc *transport.RawClient, root *os.Root, relPath, localPath, psScript string, maxBytes, parallelThreshold int64, opts Options) (int64, string, error) {
	shellID, err := openRawShellWithRetry(ctx, rc, opts, "transfer_create_shell")
	if err != nil {
		return 0, "", err
	}
	defer func() {
		if cerr := rc.DeleteShell(shellID); cerr != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to close remote transfer shell", "err", transport.RedactSecrets(cerr.Error()))
		}
	}()

	var (
		written  int64
		localSHA string
	)
	err = fsutil.StreamAtomicScoped(root, relPath, 0o600, opts.Force, func(dst *os.File) error {
		return transport.DoWithRetry(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, "transfer_download_stream", func() error {
			if serr := dst.Truncate(0); serr != nil {
				return serr
			}
			if _, serr := dst.Seek(0, io.SeekStart); serr != nil {
				return serr
			}
			written = 0
			localSHA = ""
			w, sha, polls, rawStdoutBytes, rerr := streamDownloadRawOnce(ctx, rc, shellID, psScript, dst, maxBytes, parallelThreshold, opts.Progress)
			if opts.Logger != nil {
				avg := int64(0)
				if polls > 0 {
					avg = rawStdoutBytes / int64(polls)
				}
				opts.Logger.Debug("download receive stats", "polls", polls, "stdout_bytes", rawStdoutBytes, "avg_poll_bytes", avg)
			}
			if rerr != nil {
				return rerr
			}
			written = w
			localSHA = sha
			return checkLocalDest(root, relPath, localPath, opts.Force)
		})
	})
	return written, localSHA, err
}

// streamDownloadOnce connects RunOnShell stdout to consumeDownloadStream via an
// io.Pipe and cancels the shell immediately if metadata or data validation fails.
func streamDownloadOnce(ctx context.Context, shell *winrm.Shell, psScript string, dst *os.File, maxBytes int64, progress ProgressFunc) (int64, string, error) {
	encoded := winrm.Powershell(psScript)
	if encoded == "" {
		return 0, "", errors.New("failed to encode PowerShell download command")
	}

	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	pr, pw := io.Pipe()
	var (
		wg        sync.WaitGroup
		parseErr  error
		written   int64
		remoteSHA string
		localSHA  string
	)
	wg.Go(func() {
		defer func() {
			if parseErr != nil {
				_ = pr.CloseWithError(parseErr)
				cancel()
			} else {
				_ = pr.Close()
			}
		}()
		written, _, remoteSHA, localSHA, parseErr = consumeDownloadStream(pr, dst, maxBytes, -1, progress)
	})

	errBuf := &cappedBuffer{max: 64 * 1024}
	code, runErr := transport.RunOnShell(streamCtx, shell, encoded, nil, nil, pw, errBuf)
	_ = pw.Close()
	wg.Wait()

	return finalizeDownload(written, remoteSHA, localSHA, parseErr, runErr, code, errBuf.buf.String())
}

// streamDownloadRawOnce polls RawClient.Receive into consumeDownloadStream via an
// io.Pipe, returning poll count and raw stdout byte count for debug telemetry.
func streamDownloadRawOnce(ctx context.Context, rc *transport.RawClient, shellID, psScript string, dst *os.File, maxBytes, parallelThreshold int64, progress ProgressFunc) (int64, string, int, int64, error) {
	encoded := winrm.Powershell(psScript)
	if encoded == "" {
		return 0, "", 0, 0, errors.New("failed to encode PowerShell download command")
	}
	cmdID, err := rc.Execute(shellID, encoded)
	if err != nil {
		return 0, "", 0, 0, err
	}

	pr, pw := io.Pipe()
	var (
		wg        sync.WaitGroup
		aborted   atomic.Bool
		parseErr  error
		written   int64
		remoteSHA string
		localSHA  string
	)
	wg.Go(func() {
		defer func() {
			if parseErr != nil {
				aborted.Store(true)
				_ = pr.CloseWithError(parseErr)
			} else {
				_ = pr.Close()
			}
		}()
		written, _, remoteSHA, localSHA, parseErr = consumeDownloadStream(pr, dst, maxBytes, parallelThreshold, progress)
	})

	errBuf := &cappedBuffer{max: 64 * 1024}
	var (
		polls    int
		totalOut int64
		cw       = &countingWriter{w: pw, n: &totalOut}
		exitCode int
		runErr   error
	)
	for {
		if ctx.Err() != nil {
			_ = rc.Signal(shellID, cmdID)
			runErr = ctx.Err()
			break
		}
		done, code, rerr := rc.Receive(shellID, cmdID, cw, errBuf)
		polls++
		if rerr != nil {
			if strings.Contains(rerr.Error(), "OperationTimeout") {
				continue
			}
			if aborted.Load() {
				// Consumer rejected metadata/data or switched to parallel; terminate remote stream.
				_ = rc.Signal(shellID, cmdID)
				break
			}
			runErr = rerr
			break
		}
		if done {
			exitCode = code
			break
		}
	}
	_ = pw.Close()
	wg.Wait()

	w, sha, ferr := finalizeDownload(written, remoteSHA, localSHA, parseErr, runErr, exitCode, errBuf.buf.String())
	return w, sha, polls, totalOut, ferr
}

// finalizeDownload reconciles consumer and transport errors, checks remote exit
// code and metadata presence, and verifies SHA-256 in constant time.
func finalizeDownload(written int64, remoteSHA, localSHA string, parseErr, runErr error, exitCode int, stderrText string) (int64, string, error) {
	if parseErr != nil {
		return 0, "", parseErr
	}
	if runErr != nil {
		return 0, "", runErr
	}
	if exitCode != 0 {
		return 0, "", fmt.Errorf("remote PowerShell exited %d: %s", exitCode, strings.TrimSpace(stderrText))
	}
	if remoteSHA == "" {
		return 0, "", errors.New("remote did not emit transfer metadata")
	}
	if subtle.ConstantTimeCompare([]byte(localSHA), []byte(remoteSHA)) != 1 {
		return 0, "", fmt.Errorf("SHA-256 verification failed: local=%s remote=%s", localSHA, remoteSHA)
	}
	return written, localSHA, nil
}

// countingWriter wraps an io.Writer to track total bytes successfully written.
type countingWriter struct {
	w io.Writer
	n *int64
}

// Write forwards p to the underlying writer and adds the written byte count to n.
func (c *countingWriter) Write(p []byte) (int, error) {
	nw, err := c.w.Write(p)
	*c.n += int64(nw)
	return nw, err
}

// --- Stream Parsing & Integrity Verification ---

// consumeDownloadStream parses the bounded ASCII metadata header, optionally
// returns *errUseParallel when remoteSize >= parallelThreshold, and otherwise
// streams the exact declared byte count to dst while computing its SHA-256.
func consumeDownloadStream(r io.Reader, dst *os.File, maxBytes, parallelThreshold int64, progress ProgressFunc) (written, remoteSize int64, remoteSHA, localSHA string, err error) {
	br := bufio.NewReaderSize(r, streamBufferBytes)
	header, herr := readLineBounded(br, 4096)
	if herr != nil {
		if errors.Is(herr, io.EOF) {
			return 0, 0, "", "", nil
		}
		return 0, 0, "", "", fmt.Errorf("read remote metadata header: %w", herr)
	}
	sz, sha, perr := parseRemoteMeta(header, maxBytes)
	if perr != nil {
		return 0, 0, "", "", perr
	}
	remoteSize = sz
	remoteSHA = sha
	if parallelThreshold > 0 && remoteSize >= parallelThreshold {
		return 0, remoteSize, remoteSHA, "", &errUseParallel{size: remoteSize, sha: remoteSHA}
	}

	hasher := sha256.New()
	buf := make([]byte, streamBufferBytes)
	for {
		n, rerr := br.Read(buf)
		if n > 0 {
			if written+int64(n) > maxBytes {
				return 0, remoteSize, remoteSHA, "", fmt.Errorf("downloaded data exceeds limit of %d bytes", maxBytes)
			}
			if written+int64(n) > remoteSize {
				return 0, remoteSize, remoteSHA, "", fmt.Errorf("remote returned oversized data at offset %d: exceeds declared size %d", written, remoteSize)
			}
			if _, werr := dst.Write(buf[:n]); werr != nil {
				return 0, remoteSize, remoteSHA, "", fmt.Errorf("write local temp file: %w", werr)
			}
			_, _ = hasher.Write(buf[:n])
			written += int64(n)
			if progress != nil {
				progress(written, remoteSize)
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			return 0, remoteSize, remoteSHA, "", fmt.Errorf("read remote stream at offset %d: %w", written, rerr)
		}
	}
	if written != remoteSize {
		return 0, remoteSize, remoteSHA, "", fmt.Errorf("remote stream truncated: got %d bytes, expected %d", written, remoteSize)
	}
	return written, remoteSize, remoteSHA, hex.EncodeToString(hasher.Sum(nil)), nil
}

// readLineBounded reads up to maxBytes until '\n' or EOF without unbounded memory growth.
func readLineBounded(br *bufio.Reader, maxBytes int) (string, error) {
	var buf []byte
	for {
		frag, err := br.ReadSlice('\n')
		if len(buf)+len(frag) > maxBytes {
			return "", fmt.Errorf("remote line exceeded safety cap of %d bytes", maxBytes)
		}
		buf = append(buf, frag...)
		if err == nil {
			return string(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		return string(buf), err
	}
}

// hashFileSHA256 rewinds f, hashes up to maxBytes+1 bytes, and verifies the hashed
// length matches expectedSize and stays within maxBytes.
func hashFileSHA256(f *os.File, expectedSize, maxBytes int64, displayPath string) (string, error) {
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return "", fmt.Errorf("seek local file %q: %w", displayPath, err)
	}
	hasher := sha256.New()
	n, err := io.Copy(hasher, io.LimitReader(f, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("hash local file %q: %w", displayPath, err)
	}
	if n > maxBytes {
		return "", fmt.Errorf("local file size exceeds limit of %d bytes", maxBytes)
	}
	if n != expectedSize {
		return "", fmt.Errorf("local file %q changed during upload (expected %d bytes, hashed %d)", displayPath, expectedSize, n)
	}
	return hex.EncodeToString(hasher.Sum(nil)), nil
}

// --- Local Filesystem Guards & Buffering ---

// openVerifiedLocalSource opens relPath inside root only if it is a regular,
// non-symlink file within maxBytes, re-checking the opened file descriptor.
func openVerifiedLocalSource(root *os.Root, relPath, displayPath string, maxBytes int64) (*os.File, int64, error) {
	linfo, err := root.Lstat(relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("stat local file %q: %w", displayPath, err)
	}
	if linfo.Mode()&os.ModeSymlink != 0 || !linfo.Mode().IsRegular() {
		return nil, 0, fmt.Errorf("local file %q must be a regular non-symlink file", displayPath)
	}
	if linfo.Size() > maxBytes {
		return nil, 0, fmt.Errorf("local file size %d exceeds limit of %d bytes", linfo.Size(), maxBytes)
	}

	f, err := root.Open(relPath)
	if err != nil {
		return nil, 0, fmt.Errorf("open local file %q: %w", displayPath, err)
	}
	// Re-verify opened fd metadata to close any TOCTOU window.
	finfo, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, 0, fmt.Errorf("stat opened local file %q: %w", displayPath, err)
	}
	if !finfo.Mode().IsRegular() {
		_ = f.Close()
		return nil, 0, fmt.Errorf("local file %q is no longer a regular file", displayPath)
	}
	if finfo.Size() > maxBytes {
		_ = f.Close()
		return nil, 0, fmt.Errorf("local file size %d exceeds limit of %d bytes", finfo.Size(), maxBytes)
	}
	return f, finfo.Size(), nil
}

// checkLocalDest verifies relPath does not exist (unless force is true) and
// refuses to overwrite symlinks or non-regular files.
func checkLocalDest(root *os.Root, relPath, displayPath string, force bool) error {
	info, err := root.Lstat(relPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat local file %q: %w", displayPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to overwrite non-regular/symlink path %q", displayPath)
	}
	if !force {
		return fmt.Errorf("local file %q already exists (pass --force to overwrite)", displayPath)
	}
	return nil
}

// cappedBuffer is a bytes.Buffer wrapper that rejects writes exceeding max bytes.
type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

// Write appends p to buf unless doing so would exceed the configured safety cap.
func (c *cappedBuffer) Write(p []byte) (int, error) {
	if c.max > 0 && c.buf.Len()+len(p) > c.max {
		return 0, fmt.Errorf("remote output exceeded safety cap of %d bytes", c.max)
	}
	return c.buf.Write(p)
}
