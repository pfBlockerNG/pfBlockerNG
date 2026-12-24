//go:build linux

// Command pfb_nft_outpost is the Outpost of a Linux platform that keeps pfBlockerNG's sets in an nftables table (#4765).
// It serves Core's job link at a Unix socket and carries out the CrowdSec bouncer's tables operations, the iphole job of a
// temporary IP unlock and the apply job of an Update on set files it keeps for the platform to load the sets from, refilling
// each set whole after each change, serves Core the local feeds, and sends Core the packets that pfBlockerNG's rules log (docs/misc/nft-outpost.md).
//
//	pfb_nft_outpost --jobs-socket PATH --core-uid UID --set-dir PATH [--core-socket PATH] [--log-group N] [--feed-local-dir DIR]... [--table "inet andaru"] [--nft /usr/sbin/nft]
//
//	--jobs-socket PATH  listen for Core here (an absolute path; the platform makes its folder)
//	--core-uid UID      admit only connections from this user id: Core's
//	--set-dir PATH      keep the set files, their lock and the apply's cursors here (an absolute path; the platform makes it)
//	--core-socket PATH  Core's API socket, which the apply job fetches the sets from (an absolute path; without it the
//	                    apply job is refused)
//	--log-group N       send Core the packets that rules log to this NFLOG group, 0 to 65535, as firewall events (#4854);
//	                    needs --core-socket. Without it nothing is read
//	--feed-local-dir DIR  a folder (an absolute path, repeatable) a local (file://) feed may sit directly in: the localfeed
//	                    job serves Core such a feed's bytes (#5092); without one the job is refused
//	--table "FAMILY NAME"  the nftables table that holds the sets (default "inet andaru")
//	--nft PATH          the nft program (default /usr/sbin/nft)
//
// It exits 2 on a usage error and 1 when it cannot listen or stops listening.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/peercred"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr)) }

func run(args []string, stderr io.Writer) int {
	fl := flag.NewFlagSet("pfb_nft_outpost", flag.ContinueOnError)
	fl.SetOutput(stderr)
	socket := fl.String("jobs-socket", "", "listen for Core at this Unix socket (an absolute path)")
	uid := fl.String("core-uid", "", "admit only connections from this user id")
	dir := fl.String("set-dir", "", "keep the set files and their lock in this folder (an absolute path)")
	table := fl.String("table", "inet andaru", "the nftables table that holds the sets")
	nft := fl.String("nft", "/usr/sbin/nft", "the nft program (an absolute path)")
	core := fl.String("core-socket", "", "Core's API socket, which the apply job fetches the sets from (an absolute path)")
	logGroup := fl.String("log-group", "", "send Core the packets that rules log to this NFLOG group (0 to 65535; needs --core-socket)")
	var feeds []string
	fl.Func("feed-local-dir", "a folder a local feed may sit directly in (an absolute path, repeatable)", func(v string) error {
		feeds = append(feeds, v)
		return nil
	})
	if err := fl.Parse(args); err != nil {
		return 2
	}
	coreUID, err := strconv.ParseUint(*uid, 10, 32)
	group, groupErr := strconv.ParseUint(*logGroup, 10, 16)
	switch {
	case fl.NArg() > 0:
		err = fmt.Errorf("unexpected argument %q", fl.Arg(0))
	case err != nil:
		err = fmt.Errorf("--core-uid %q is no user id", *uid)
	case !filepath.IsAbs(*socket) || !filepath.IsAbs(*dir) || !filepath.IsAbs(*nft) || *core != "" && !filepath.IsAbs(*core) ||
		slices.ContainsFunc(feeds, func(d string) bool { return !filepath.IsAbs(d) }):
		err = errors.New("--jobs-socket, --set-dir, --core-socket, --feed-local-dir and --nft take absolute paths")
	case !tableName(*table):
		err = fmt.Errorf("--table %q is no nftables family and table name", *table)
	case *logGroup != "" && groupErr != nil:
		err = fmt.Errorf("--log-group %q is no NFLOG group, 0 to 65535", *logGroup)
	case *logGroup != "" && *core == "":
		err = errors.New("--log-group needs --core-socket")
	}
	if err != nil {
		fmt.Fprintln(stderr, "pfb_nft_outpost:", err)
		fmt.Fprintln(stderr, `pfb_nft_outpost: usage: pfb_nft_outpost --jobs-socket PATH --core-uid UID --set-dir PATH [--core-socket PATH] [--log-group N] [--feed-local-dir DIR]... [--table "inet andaru"] [--nft /usr/sbin/nft]`)
		return 2
	}
	logger := log.New(stderr, "pfb_nft_outpost: ", 0)
	ln, err := listen(*socket)
	if err != nil {
		logger.Print(err)
		return 1
	}
	s := newServer(*dir, *table, uint32(coreUID), runNft(*nft), logger.Printf)
	s.peerUID = peercred.UID
	s.core, s.feeds = *core, feeds
	if *logGroup != "" {
		s.logGroup = strconv.FormatUint(group, 10) // nft reads a number that starts with a zero as octal
		defer newNflog(uint16(group), newCoreAPI(*core).sendEvents, logger.Printf).start()()
	}
	logger.Print(s.serve(ln))
	return 1
}

// tableName reports whether t is an nftables family and a table name of letters, digits and underscores.
func tableName(t string) bool {
	family, name, ok := strings.Cut(t, " ")
	_, known := nftFamilies[family]
	return ok && known && name != "" && strings.Trim(name, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == ""
}

// listen listens for Core at path with mode 0660, first removing a socket an Outpost that died left there.
func listen(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().Type() == fs.ModeSocket {
		_ = os.Remove(path)
	}
	ln, err := net.ListenUnix("unixpacket", &net.UnixAddr{Name: path, Net: "unixpacket"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}
