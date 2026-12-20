// Parallel range-download support for files at or above minParallelDownloadBytes.
//
// After Download's single metadata shell reports a file size >= 1 MiB and its
// SHA-256 digest, downloadParallel pre-allocates a scoped 0600 temp file,
// divides the file into contiguous byte ranges (distributing any remainder one
// byte per leading worker), and runs concurrent RawClient range workers writing
// disjoint offsets with WriteAt. Once all workers succeed, the assembled file
// is hashed end-to-end and verified in constant time before atomic commit.
package transfer

import (
	"context"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/edsilegxrepo/winrm-cli/internal/fsutil"
	"github.com/edsilegxrepo/winrm-cli/internal/transport"
	"github.com/masterzen/winrm"
)

// --- Concurrency Constants & Handoff Signal ---

const (
	// DefaultDownloadConcurrency is the default worker count for large downloads.
	DefaultDownloadConcurrency = 4
	// MaxDownloadConcurrency caps concurrent shells well below Windows' default MaxShellsPerUser (30).
	MaxDownloadConcurrency = 16
	// minParallelDownloadBytes avoids spawning extra shells for small files (< 1 MiB).
	minParallelDownloadBytes = 1024 * 1024
)

// errUseParallel signals Download that the single-shell metadata header indicated
// a file >= minParallelDownloadBytes so Download should switch to parallel range workers.
type errUseParallel struct {
	size int64
	sha  string
}

// Error implements error for errUseParallel.
func (e *errUseParallel) Error() string {
	return "switch to parallel download"
}

// ValidateDownloadConcurrency validates --download-concurrency (0 uses default 1 for library callers).
func ValidateDownloadConcurrency(n int) error {
	if n == 0 {
		return nil
	}
	if n < 1 || n > MaxDownloadConcurrency {
		return fmt.Errorf("--download-concurrency must be between 1 and %d, got %d", MaxDownloadConcurrency, n)
	}
	return nil
}

// --- Metadata Parsing & PowerShell Range Scripts ---

// parseRemoteMeta parses and validates the "<size> <sha256>" header emitted by
// remote download scripts, enforcing non-negative size <= maxBytes and 64-char hex SHA-256.
func parseRemoteMeta(header string, maxBytes int64) (int64, string, error) {
	fields := strings.Fields(strings.TrimSpace(header))
	if len(fields) != 2 {
		return 0, "", fmt.Errorf("unexpected remote metadata output %q", header)
	}
	sz, perr := strconv.ParseInt(fields[0], 10, 64)
	if perr != nil || sz < 0 {
		return 0, "", fmt.Errorf("invalid remote file size %q", fields[0])
	}
	if sz > maxBytes {
		return 0, "", fmt.Errorf("remote file size %d exceeds limit of %d bytes", sz, maxBytes)
	}
	sha := strings.ToLower(fields[1])
	if len(sha) != 64 {
		return 0, "", fmt.Errorf("invalid remote SHA-256 digest length %d (expected 64 hex chars)", len(sha))
	}
	if _, err := hex.DecodeString(sha); err != nil {
		return 0, "", fmt.Errorf("invalid remote SHA-256 digest %q: must be hexadecimal", fields[1])
	}
	return sz, sha, nil
}

// buildMetaOrSmallScript returns a PowerShell script that validates the remote
// file (exit 4 if missing, exit 5 if over maxBytes), writes the ASCII metadata
// line, and streams the body immediately only when size < threshold so small
// downloads stay in a single shell.
func buildMetaOrSmallScript(pathExpr string, maxBytes, threshold int64) string {
	return fmt.Sprintf(
		"$ErrorActionPreference='Stop';$p=%s;"+
			"if(-not (Test-Path -LiteralPath $p -PathType Leaf)){Write-Error 'remote file not found';exit 4};"+
			"$len=(Get-Item -LiteralPath $p).Length;"+
			"if($len -gt %d){Write-Error \"remote file size $len exceeds limit of %d bytes\";exit 5};"+
			"$h=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant();"+
			"$out=[Console]::OpenStandardOutput();"+
			"$hdr=[System.Text.Encoding]::ASCII.GetBytes(\"$len $h`n\");$out.Write($hdr,0,$hdr.Length);"+
			"if($len -lt %d){$fs=[System.IO.File]::OpenRead($p);try{$fs.CopyTo($out,%d)}finally{$fs.Close()}};$out.Flush()",
		pathExpr, maxBytes, maxBytes, threshold, streamBufferBytes,
	)
}

// buildRangeScript returns a PowerShell script that opens pathExpr with
// FileShare::Read (allowing concurrent workers), seeks to offset, and writes
// exactly length raw bytes to stdout, throwing on unexpected EOF.
func buildRangeScript(pathExpr string, offset, length int64) string {
	return fmt.Sprintf(
		"$ErrorActionPreference='Stop';$p=%s;"+
			"$fs=[System.IO.File]::Open($p,[System.IO.FileMode]::Open,[System.IO.FileAccess]::Read,[System.IO.FileShare]::Read);"+
			"try{"+
			"[void]$fs.Seek(%d,[System.IO.SeekOrigin]::Begin);"+
			"$out=[Console]::OpenStandardOutput();"+
			"$rem=[int64]%d;$buf=New-Object byte[] %d;"+
			"while($rem -gt 0){"+
			"$toRead=[int][Math]::Min([int64]$buf.Length,$rem);"+
			"$n=$fs.Read($buf,0,$toRead);"+
			"if($n -le 0){throw 'unexpected EOF'};"+
			"$out.Write($buf,0,$n);$rem-=$n"+
			"}"+
			"}finally{$fs.Close();$out.Flush()}",
		pathExpr, offset, length, streamBufferBytes,
	)
}

// --- Raw Shell Helper & Parallel Download Orchestrator ---

// openRawShellWithRetry opens a RawClient shell with transient-error retries and backoff.
func openRawShellWithRetry(ctx context.Context, rc *transport.RawClient, opts Options, op string) (string, error) {
	var shellID string
	err := transport.DoWithRetry(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, op, func() error {
		var serr error
		shellID, serr = rc.OpenShell()
		return serr
	})
	if err != nil {
		return "", fmt.Errorf("create shell: %w", err)
	}
	return shellID, nil
}

// downloadParallel pre-allocates a 0600 scoped temp file, fans out worker
// goroutines over contiguous byte ranges, cancels all peers on first error, and
// verifies full-file SHA-256 before committing atomically to relPath.
func downloadParallel(ctx context.Context, root *os.Root, relPath, localPath, pathExpr string, remoteSize int64, remoteSHA string, maxBytes int64, workers int, opts Options) (int64, string, error) {
	workers = min(max(workers, 1), MaxDownloadConcurrency)
	if int64(workers) > remoteSize {
		workers = max(1, int(remoteSize))
	}

	var (
		progressBytes atomic.Int64
		progressMu    sync.Mutex
	)
	// Serialize Progress callbacks because range workers run concurrently.
	reportProgress := func(delta int64) {
		cur := progressBytes.Add(delta)
		if opts.Progress != nil {
			progressMu.Lock()
			opts.Progress(cur, remoteSize)
			progressMu.Unlock()
		}
	}

	err := fsutil.StreamAtomicScoped(root, relPath, 0o600, opts.Force, func(dst *os.File) error {
		if err := dst.Truncate(remoteSize); err != nil {
			return fmt.Errorf("pre-allocate local temp file: %w", err)
		}

		groupCtx, cancel := context.WithCancel(ctx)
		defer cancel()

		// Split remoteSize evenly; assign the remainder 1 byte each to the first workers.
		chunkBase := remoteSize / int64(workers)
		remainder := remoteSize % int64(workers)

		var (
			wg      sync.WaitGroup
			errOnce sync.Once
			firstEr error
			polls   atomic.Int64
			bytesIn atomic.Int64
		)
		recordErr := func(e error) {
			errOnce.Do(func() {
				firstEr = e
				cancel()
			})
		}

		off := int64(0)
		for i := 0; i < workers; i++ {
			length := chunkBase
			if int64(i) < remainder {
				length++
			}
			rangeStart := off
			rangeLen := length
			off += length
			workerID := i

			wg.Go(func() {
				if werr := runDownloadWorker(groupCtx, workerID, dst, pathExpr, rangeStart, rangeLen, opts, reportProgress, &polls, &bytesIn); werr != nil {
					recordErr(werr)
				}
			})
		}
		wg.Wait()

		if opts.Logger != nil {
			totalPolls := polls.Load()
			totalBytes := bytesIn.Load()
			avg := int64(0)
			if totalPolls > 0 {
				avg = totalBytes / totalPolls
			}
			opts.Logger.Debug("parallel download receive stats", "workers", workers, "polls", totalPolls, "stdout_bytes", totalBytes, "avg_poll_bytes", avg)
		}
		if firstEr != nil {
			return firstEr
		}

		localSHA, serr := hashFileSHA256(dst, remoteSize, maxBytes, localPath)
		if serr != nil {
			return serr
		}
		if subtle.ConstantTimeCompare([]byte(localSHA), []byte(remoteSHA)) != 1 {
			return fmt.Errorf("SHA-256 verification failed: local=%s remote=%s", localSHA, remoteSHA)
		}
		return checkLocalDest(root, relPath, localPath, opts.Force)
	})
	if err != nil {
		return 0, "", err
	}
	return remoteSize, remoteSHA, nil
}

// --- Range Worker & Positional Writer ---

// runDownloadWorker opens a dedicated RawClient and shell for one byte range,
// retries transient failures (rolling back reported progress on retry), and
// verifies exact byte length and remote exit status.
func runDownloadWorker(ctx context.Context, workerID int, dst *os.File, pathExpr string, rangeStart, rangeLen int64, opts Options, report func(int64), polls, bytesIn *atomic.Int64) error {
	rc, err := opts.NewRawClient()
	if err != nil {
		return fmt.Errorf("worker %d create client: %w", workerID, err)
	}
	shellID, err := openRawShellWithRetry(ctx, rc, opts, "transfer_parallel_shell")
	if err != nil {
		return fmt.Errorf("worker %d %w", workerID, err)
	}
	defer func() {
		if cerr := rc.DeleteShell(shellID); cerr != nil && opts.Logger != nil {
			opts.Logger.Debug("failed to close parallel download shell", "worker", workerID, "err", transport.RedactSecrets(cerr.Error()))
		}
	}()

	encoded := winrm.Powershell(buildRangeScript(pathExpr, rangeStart, rangeLen))
	if encoded == "" {
		return fmt.Errorf("worker %d failed to encode range script", workerID)
	}

	var prevReported int64
	return transport.DoWithRetry(ctx, opts.Retries, 250*time.Millisecond, opts.Logger, "transfer_download_range", func() error {
		// Subtract bytes reported by the failed attempt so aggregate progress stays accurate.
		if prevReported > 0 {
			report(-prevReported)
			prevReported = 0
		}
		cmdID, cerr := rc.Execute(shellID, encoded)
		if cerr != nil {
			return fmt.Errorf("worker %d execute range [%d,+%d]: %w", workerID, rangeStart, rangeLen, cerr)
		}
		w := &rangeWriter{
			dst:    dst,
			base:   rangeStart,
			limit:  rangeLen,
			report: report,
			bytes:  bytesIn,
		}
		errBuf := &cappedBuffer{max: 64 * 1024}
		for {
			if ctx.Err() != nil {
				_ = rc.Signal(shellID, cmdID)
				prevReported = w.written
				return ctx.Err()
			}
			done, code, rerr := rc.Receive(shellID, cmdID, w, errBuf)
			polls.Add(1)
			if rerr != nil {
				if strings.Contains(rerr.Error(), "OperationTimeout") {
					continue
				}
				if w.err != nil {
					// Local write/overflow error: stop the remote stream immediately.
					_ = rc.Signal(shellID, cmdID)
				}
				prevReported = w.written
				return fmt.Errorf("worker %d receive range [%d,+%d]: %w", workerID, rangeStart, rangeLen, rerr)
			}
			if done {
				prevReported = w.written
				if code != 0 {
					return fmt.Errorf("worker %d remote PowerShell exited %d: %s", workerID, code, strings.TrimSpace(errBuf.buf.String()))
				}
				if w.written != rangeLen {
					return fmt.Errorf("worker %d truncated range [%d,+%d]: got %d bytes", workerID, rangeStart, rangeLen, w.written)
				}
				return nil
			}
		}
	})
}

// rangeWriter writes a worker's sequential stdout stream to its assigned disjoint
// offset slice in dst using positional WriteAt, guarding against range overflow.
type rangeWriter struct {
	dst     *os.File
	base    int64
	limit   int64
	written int64
	report  func(int64)
	bytes   *atomic.Int64
	err     error
}

// Write rejects writes beyond limit and writes p to dst at base+written.
func (rw *rangeWriter) Write(p []byte) (int, error) {
	if rw.written+int64(len(p)) > rw.limit {
		rw.err = fmt.Errorf("remote range overflow at offset %d (limit %d)", rw.base+rw.written, rw.limit)
		return 0, rw.err
	}
	n, err := rw.dst.WriteAt(p, rw.base+rw.written)
	if n > 0 {
		rw.written += int64(n)
		rw.bytes.Add(int64(n))
		if rw.report != nil {
			rw.report(int64(n))
		}
	}
	if err != nil {
		rw.err = err
	}
	return n, err
}
