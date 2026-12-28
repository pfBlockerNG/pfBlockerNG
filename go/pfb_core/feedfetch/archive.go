package feedfetch

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

// Containers: the standard library in place of the unzip, gunzip, bzip2 and tar that the former PHP pfb_download() ran. An archive is
// read the way `tar -xOf` and `gunzip -c` read it: every member's bytes, concatenated, and no member name ever reaches the
// file system (the ADR-46 member guard belongs to the Extras extractions, which write names).

const (
	// maxExtract is what `ulimit -f 4194304` lets one file hold under FreeBSD's sh, in 512-byte blocks: PHP's ceiling on
	// an extracted payload. It is per file, not per archive, and no ratio is bounded (#2658).
	maxExtract = 4194304 * 512
	// maxListing is what the list of an archive's members may take: each one's name and the memberCost bytes a zip's directory
	// has for it at least. It is room for some 50,000 members with names of 30 bytes, fewer in a zip that says more of each.
	maxListing = 4 << 20
	memberCost = 46
	zip64End   = 56 // the size of a zip64 end record, which archive/zip reads by itself

	exitFailed  = 1   // an extraction that ended in an error
	exitCeiling = 153 // SIGXFSZ (128 + 25): the writer that outgrew the ceiling
)

func init() {
	zip.RegisterDecompressor(12, func(r io.Reader) io.ReadCloser {
		return io.NopCloser(bzip2.NewReader(r))
	})
}

var (
	errCeiling = errors.New("extraction outgrew the per-file ceiling")
	errListing = errors.New("the list of the archive's members is too large")
)

// ctxReader ends a read once the context is done, so an extraction or a structural test stops with it (PHP has no
// wall-clock bound on either). It wraps what a decompressor yields, never what it reads: a bomb turns 4 KiB of bzip2
// into hundreds of MiB, which a poll of the input lets run on past the context (a 4 GiB bomb by 16 s, #3973).
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}

// inflate is the stream a gzip or bzip2 file holds, read under the context.
func inflate(ctx context.Context, mime string, f io.Reader) (io.Reader, error) {
	if mime == mimeBzip2 {
		return ctxReader{ctx, bzip2.NewReader(f)}, nil
	}
	zr, err := gzip.NewReader(f)
	if err != nil {
		return nil, err
	}
	return ctxReader{ctx, zr}, nil
}

// structural is the structural test of an archive (unzip -t, gunzip -t, bzip2 -t, tar -tf): the whole of it is read, and the
// checks each format carries (a gzip's CRC, a zip's central directory and member CRCs, a tar's header sums) must hold.
// An archive with nothing in it fails, as unzip -t's exit status says. What a gzip, bzip2 or zip member holds goes to out:
// io.Discard, which a test replaces to count it.
func structural(ctx context.Context, mime, path string, out io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	switch mime {
	case mimeGzip, mimeBzip2:
		zr, err := inflate(ctx, mime, f)
		if err != nil {
			return err
		}
		_, err = io.Copy(out, zr)
		return err
	case mimeZip:
		zr, err := openZip(f)
		if err != nil {
			return err
		}
		if len(zr.File) == 0 {
			return errors.New("zip without members")
		}
		for _, zf := range zr.File {
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			_, err = io.Copy(out, ctxReader{ctx, rc})
			rc.Close()
			if err != nil {
				return err
			}
		}
		return nil
	case mimeTar:
		tr := tar.NewReader(f)
		for {
			if err := ctx.Err(); err != nil {
				return err
			}
			if _, err := tr.Next(); errors.Is(err, io.EOF) {
				return nil
			} else if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
				return err
			}
		}
	}
	return nil
}

// listingReader fails the reads past left bytes until listed is set: zip.NewReader keeps every directory entry it finds, however
// many the end record declares. It sets memory aside for the declared ones first, so a zip64 end record that declares more than fit
// fails as well; the other kind cannot declare more than 65535.
type listingReader struct {
	r      io.ReaderAt
	left   int
	listed bool
}

func (l *listingReader) ReadAt(p []byte, off int64) (int, error) {
	if !l.listed {
		if l.left -= len(p); l.left < 0 {
			return 0, errListing
		}
	}
	n, err := l.r.ReadAt(p, off)
	if !l.listed && n == zip64End && len(p) == zip64End && string(p[:4]) == "PK\x06\x06" && binary.LittleEndian.Uint64(p[32:]) > maxListing/memberCost {
		return 0, errListing
	}
	return n, err
}

// openZip reads the central directory, of at most maxListing bytes. A member name that would leave its directory is no fault
// here: nothing is extracted to a name.
func openZip(f *os.File) (*zip.Reader, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	l := &listingReader{r: f, left: maxListing}
	zr, err := zip.NewReader(l, info.Size())
	l.listed = true
	if errors.Is(err, zip.ErrInsecurePath) {
		err = nil
	}
	return zr, err
}

// capWriter refuses the write that would take a file past limit bytes: the one RLIMIT_FSIZE kills a writer for.
type capWriter struct {
	w    io.Writer
	left int64 // bytes it may still write
	over bool  // a write was refused: a writer that only sees its own error, such as a program on a pipe, cannot tell why
}

func (c *capWriter) Write(p []byte) (int, error) {
	if int64(len(p)) > c.left {
		c.over = true
		return 0, errCeiling
	}
	c.left -= int64(len(p))
	return c.w.Write(p)
}

// capReader is capWriter for a stream read rather than written: past left bytes it fails with errCeiling.
type capReader struct {
	r    io.Reader
	left int64 // bytes it may still read
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.left -= int64(n); c.left < 0 {
		return 0, errCeiling
	}
	return n, err
}

// commaWriter is `sed 's/,[[:space:]]/; /g' | tr ',' '\n'`, the zip workaround for lists that keep their entries on one
// line (SFS, hpHosts): a comma and the one white-space byte after it become "; ", any other comma a newline. sed works a
// line at a time, so a comma before a newline is a plain comma; shortcut: white space is ASCII (sed's locale may add more).
type commaWriter struct {
	w       io.Writer
	pending bool // a comma whose follower has not arrived yet
	buf     []byte
}

func (c *commaWriter) Write(p []byte) (int, error) {
	out := c.buf[:0]
	for _, b := range p {
		if c.pending {
			c.pending = false
			if b == ' ' || b == '\t' || b == '\v' || b == '\f' || b == '\r' {
				out = append(out, ';', ' ')
				continue
			}
			out = append(out, '\n')
		}
		if b == ',' {
			c.pending = true
			continue
		}
		out = append(out, b)
	}
	c.buf = out
	if _, err := c.w.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

// flush ends the stream: a comma last of all is a newline.
func (c *commaWriter) flush() error {
	if !c.pending {
		return nil
	}
	c.pending = false
	_, err := c.w.Write([]byte{'\n'})
	return err
}

// jsonOpening is how a zip member that is JSON starts. Its commas stay: they are JSON's own, and without them neither the converter
// check nor a script could read it (issue #5136).
var jsonOpening = regexp.MustCompile(`\A\x{FEFF}?\s*(?:\{|\[\s*[\[{"])`)

// innerType is what `file -bZ --mime-type` says of a gzip or bzip2 body: the type of the stream it holds.
func innerType(ctx context.Context, mime, path string) string {
	f, err := os.Open(path)
	if err != nil {
		return mimeOctet
	}
	defer f.Close()
	zr, err := inflate(ctx, mime, f)
	if err != nil {
		return mimeOctet
	}
	return innerVerdict(zr)
}

// extract writes the payload of the archive at path to w: a gzip's or bzip2's stream (a tar's members when tarInner), a
// tar's members, a zip's members through commaWriter but for JSON. A non-regular member (a directory, a link) has no bytes to add.
func extract(ctx context.Context, mime, path string, tarInner bool, w io.Writer) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var src io.Reader
	switch mime {
	case mimeGzip, mimeBzip2:
		zr, err := inflate(ctx, mime, f)
		if err != nil {
			return err
		}
		src = zr
	case mimeZip:
		zr, err := openZip(f)
		if err != nil {
			return err
		}
		cw := &commaWriter{w: w}
		for _, zf := range zr.File {
			if !zf.Mode().IsRegular() {
				continue
			}
			rc, err := zf.Open()
			if err != nil {
				return err
			}
			member := bufio.NewReader(ctxReader{ctx, rc})
			head, _ := member.Peek(member.Size()) // an error is the copy's to meet
			if jsonOpening.Match(head) {
				if err = cw.flush(); err == nil {
					_, err = io.Copy(w, member)
				}
			} else {
				_, err = io.Copy(cw, member)
			}
			rc.Close()
			if err != nil {
				return err
			}
		}
		return cw.flush()
	default:
		src = f
		tarInner = true
	}
	if !tarInner {
		_, err = io.Copy(w, src) // a gzip's or bzip2's, minding the context (inflate)
		return err
	}
	tr := tar.NewReader(src)
	for {
		if _, err := tr.Next(); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil && !errors.Is(err, tar.ErrInsecurePath) {
			return err
		}
		if _, err := io.Copy(w, ctxReader{ctx, tr}); err != nil {
			return err
		}
	}
}

// stage extracts into a file beside the published copy (pfb_stage_publish): 0644 when it is whole, gone when it is not.
// It returns the file, or what ended the extraction.
func (f *Fetcher) stage(ctx context.Context, feed Feed, mime, raw string, tarInner bool) (string, error) {
	out, err := os.CreateTemp(feed.Dir, ".pfbstage_")
	if err != nil {
		return "", err
	}
	err = extract(ctx, mime, raw, tarInner, &capWriter{w: out, left: f.ceiling()})
	if cerr := out.Chmod(0o644); err == nil {
		err = cerr
	}
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(out.Name())
		return "", err
	}
	return out.Name(), nil
}

// ceiling is the per-file ceiling of an extraction.
func (f *Fetcher) ceiling() int64 {
	if f.extractMax > 0 {
		return f.extractMax
	}
	return maxExtract
}

// ctxEnded tells that err is the context's own: a cancelled or expired context is no fault of the feed.
func ctxEnded(err error) bool {
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// extractionFailure is the former PHP pfb_download()'s text for an extraction of what (an Extra's name in extrasExtraction, an archive's
// MIME type, or "xlsx" for a workbook) that err ended. The exit status is 153 (SIGXFSZ) for one that outgrew the ceiling,
// 0 for a Blacklist archive with no category, else 1.
func extractionFailure(what string, err error) string {
	if errors.Is(err, errTooManyXLSXAddresses) {
		return err.Error()
	}
	code := exitFailed
	switch {
	case errors.Is(err, errNoCategory):
		code = 0 // PHP's tar exits 0 on a Blacklist archive with no category
	case errors.Is(err, errCeiling):
		code = exitCeiling
	}
	var text string
	if format, ok := extrasExtraction[what]; ok {
		text = fmt.Sprintf(format, code)
	} else {
		text = mimeExtractionFailure(what, code)
	}
	if code == exitCeiling {
		text += " -- output exceeded the extraction size ceiling"
	}
	return text
}

// mimeExtractionFailure is the former PHP pfb_download()'s text for an extraction of a MIME type (or "xlsx") that ended with code.
func mimeExtractionFailure(what string, code int) string {
	var text string
	switch what {
	case mimeGzip:
		text = fmt.Sprintf("gzip extraction failed (gunzip exit %d)", code)
	case mimeBzip2:
		text = fmt.Sprintf("bzip2 extraction failed (bzip2 exit %d)", code)
	case mimeZip:
		text = fmt.Sprintf("zip publish failed (tar exit %d)", code)
	case "xlsx":
		text = fmt.Sprintf("xlsx extraction failed (script exit %d)", code)
	default:
		text = fmt.Sprintf("tar extraction failed (tar exit %d)", code)
	}
	return text
}
