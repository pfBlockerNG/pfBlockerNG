package starscript

import (
	"fmt"
	"os"
	"runtime/metrics"
	"time"
)

// memoryPoll is how often the child compares the memory it holds with its ceiling. An allocation that grows the
// heap by a gigabyte takes longer than this to fill, so the child stops with a small overshoot, not at the box's limit.
const memoryPoll = 5 * time.Millisecond

// limitMemory bounds the child at limit bytes of the memory the Go runtime holds (all it has mapped and not returned to
// the system): a watcher samples it every memoryPoll and ends the child with status 1 and a line on stderr once it holds
// more, which fails the stage and keeps the list's last feed. Being sampled, the bound can be passed by what the child
// allocates between two samples. Two bounds that were tried are not used. A data-segment limit (RLIMIT_DATA) did not
// stop a Go child on FreeBSD, which held 927 MiB under a 256 MiB limit (smoke box, FreeBSD 15 amd64). The runtime's own
// soft limit (debug.SetMemoryLimit), set beside the watcher, let one large allocation go on for 4.8 s and 950 MB before
// the watcher ran; without it the child stops at once at 16 MB.
func limitMemory(limit int64, script string) {
	go func() {
		sample := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}}
		for {
			metrics.Read(sample)
			if held := sample[0].Value.Uint64() - sample[1].Value.Uint64(); held > uint64(limit) {
				fmt.Fprintf(os.Stderr, "Starlark script %s failed: it holds %d bytes, past the child's memory ceiling of %d\n", script, held, limit)
				os.Exit(1)
			}
			time.Sleep(memoryPoll)
		}
	}()
}
