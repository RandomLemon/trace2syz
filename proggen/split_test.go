package proggen

import (
	"fmt"
	"strings"
	"testing"

	"github.com/google/syzkaller/prog"
)

// argOwners maps every argument of every call of p back to its owning call.
func argOwners(p *prog.Prog) map[prog.Arg]*prog.Call {
	owners := make(map[prog.Arg]*prog.Call)
	for _, c := range p.Calls {
		call := c
		prog.ForeachArg(c, func(a prog.Arg, _ *prog.ArgCtx) { owners[a] = call })
	}
	return owners
}

func bufferBytes(a prog.Arg) []byte {
	if ptr, ok := a.(*prog.PointerArg); ok {
		a = ptr.Res
	}
	if data, ok := a.(*prog.DataArg); ok {
		return data.Data()
	}
	return nil
}

func TestSplitKeepsEveryCallAndProducer(t *testing.T) {
	var trace strings.Builder
	trace.WriteString(`open("file", O_CREAT|O_RDWR) = 3` + "\n")
	for i := range 10 {
		fmt.Fprintf(&trace, "write(3, \"m%d\", 2) = 2\n", i)
	}
	p := parseSingleTrace(t, trace.String()).Prog
	const maxCalls = 3
	chunks, err := SplitProg(p, maxCalls)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	if len(chunks) < 2 {
		t.Fatalf("expected the %d-call program to be split, got %d chunk(s)", len(p.Calls), len(chunks))
	}
	target, err := prog.GetTarget(OS, Arch)
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for ci, chunk := range chunks {
		if len(chunk.Calls) > maxCalls {
			t.Errorf("chunk %d has %d calls, limit is %d", ci, len(chunk.Calls), maxCalls)
		}
		// The chunks are what gets written into corpus.db, so they must survive
		// the same round trip the manager performs.
		decoded, err := target.Deserialize(chunk.Serialize(), prog.NonStrict)
		if err != nil {
			t.Errorf("chunk %d does not deserialize: %v", ci, err)
			continue
		}
		if len(decoded.Calls) > maxCalls {
			t.Errorf("chunk %d decodes to %d calls, limit is %d", ci, len(decoded.Calls), maxCalls)
		}
		owners := argOwners(decoded)
		for _, call := range decoded.Calls {
			if call.Meta.Name != "write" {
				continue
			}
			// The fd of every write must still reference the open() carried
			// into the same chunk, not a defaulted resource value.
			r, ok := call.Args[0].(*prog.ResultArg)
			if !ok || r.Res == nil {
				t.Errorf("chunk %d: write fd argument lost its producer: %#v", ci, call.Args[0])
				continue
			}
			if prod, ok := owners[r.Res]; !ok || prod.Meta.Name != "open" {
				t.Errorf("chunk %d: write fd does not reference an open() in the same chunk", ci)
			}
			found[strings.TrimSuffix(string(bufferBytes(call.Args[1])), "\x00")]++
		}
	}
	for i := range 10 {
		if m := fmt.Sprintf("m%d", i); found[m] != 1 {
			t.Errorf("marker %q appears %d time(s) across chunks, want exactly once", m, found[m])
		}
	}
}

// TestSplitKeepsStructFieldResourceProducer covers C7's non-fd resources: the
// RM client handle lives in the hObjectNew output field, not in the ioctl
// return value.  The splitter must treat that field like any other ResultArg
// producer and carry the allocation into every chunk whose control consumes it.
func TestSplitKeepsStructFieldResourceProducer(t *testing.T) {
	var trace strings.Builder
	trace.WriteString(`openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3` + "\n")
	trace.WriteString(`ioctl(3, NV_ESC_RM_ALLOC, {h_root=0, h_object_parent=0, h_object_new=0xc1d00019, h_class=0x41, p_alloc_parms=0, p_rights_requested=0, params_size=0, flags=0, status=0}) = 0` + "\n")
	for i := range 6 {
		fmt.Fprintf(&trace, `ioctl(3, NV_ESC_RM_CONTROL, {h_client=0xc1d00019, h_object=0xc1d00019, cmd=0x101, flags=0, params=0x7ffd0000%04x, params_size=0x28, status=0}) = 0`+"\n", i*0x100)
	}
	p := parseSingleTrace(t, trace.String()).Prog
	const maxCalls = 3
	chunks, err := SplitProg(p, maxCalls)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	controls := 0
	for ci, chunk := range chunks {
		if len(chunk.Calls) > maxCalls {
			t.Errorf("chunk %d has %d calls, limit is %d", ci, len(chunk.Calls), maxCalls)
		}
		owners := argOwners(chunk)
		for _, call := range chunk.Calls {
			if call.Meta.Name != "ioctl$NV_ESC_RM_CONTROL" {
				continue
			}
			controls++
			fields := call.Args[2].(*prog.PointerArg).Res.(*prog.GroupArg).Inner
			hClient, ok := fields[0].(*prog.ResultArg)
			if !ok || hClient.Res == nil {
				t.Errorf("chunk %d: hClient lost its producer: %#v", ci, fields[0])
				continue
			}
			prod, ok := owners[hClient.Res]
			if !ok || prod.Meta.Name != "ioctl$NV_ESC_RM_ALLOC" {
				t.Errorf("chunk %d: hClient does not reference an alloc in the same chunk", ci)
			}
			allocFields := prod.Args[2].(*prog.PointerArg).Res.(*prog.GroupArg).Inner
			if allocFields[2] != hClient.Res {
				t.Errorf("chunk %d: hClient references a field other than hObjectNew", ci)
			}
		}
	}
	if controls != 6 {
		t.Fatalf("%d controls survived the split, want 6", controls)
	}
}

func TestSplitShortProgramIsPassedThrough(t *testing.T) {
	trace := `open("file", O_CREAT|O_RDWR) = 3` + "\n" + `write(3, "x", 1) = 1`
	p := parseSingleTrace(t, trace).Prog
	chunks, err := SplitProg(p, prog.MaxCalls)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	if len(chunks) != 1 || chunks[0] != p {
		t.Fatalf("expected the %d-call program to be returned unchanged, got %d chunk(s)", len(p.Calls), len(chunks))
	}
}

func TestSplitTruncatesWhenProducerClosureExceedsLimit(t *testing.T) {
	trace := `open("file", O_CREAT|O_RDWR) = 3` + "\n" + `write(3, "x", 1) = 1`
	p := parseSingleTrace(t, trace).Prog
	// A write needs the open that produces its fd plus itself: 2 calls, so
	// with maxCalls=1 the producer cannot travel with it.  The splitter must
	// still emit the write with a reset fd rather than fail the conversion.
	chunks, err := SplitProg(p, 1)
	if err != nil {
		t.Fatalf("SplitProg: %v", err)
	}
	for ci, chunk := range chunks {
		if len(chunk.Calls) > 1 {
			t.Fatalf("chunk %d has %d calls, limit is 1", ci, len(chunk.Calls))
		}
	}
	last := chunks[len(chunks)-1]
	if name := last.Calls[0].Meta.Name; !strings.HasPrefix(name, "write") {
		t.Fatalf("last chunk kept %q, want the write call", name)
	}
}
