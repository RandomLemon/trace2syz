package proggen

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/RandomLemon/trace2syz/parser"
	"github.com/google/syzkaller/pkg/log"
	"github.com/google/syzkaller/prog"
	_ "github.com/google/syzkaller/sys"
)

var (
	OS   = "linux"
	Arch = "amd64"
)

func parseSingleTrace(t *testing.T, data string) *Context {
	var err error
	var target *prog.Target
	var traceTree *parser.TraceTree
	var ctx *Context

	target, err = prog.GetTarget(OS, Arch)
	if err != nil {
		t.Fatalf("Failed to load target %s\n", err)
	}
	variantMap := NewCall2VariantMap()
	variantMap.Build(target)
	traceTree = parser.ParseLoop(data)
	ctx = GenSyzProg(traceTree.TraceMap[traceTree.RootPid], target, variantMap)

	ctx.FillOutMemory()
	if _, err = ValidateProg(ctx.Prog); err != nil {
		t.Fatalf("Failed to parse trace: %s", err.Error())
	}
	return ctx
}

func testMatchingCallSequence(calls []*prog.Call, seq []string) error {
	if len(seq) != len(calls) {
		for _, call := range calls {
			log.Logf(0, "call: %s", call.Meta.Name)
		}
		return fmt.Errorf("call sequence and p.Calls do not have same length %d != %d", len(seq), len(calls))
	}
	for i, call := range calls {
		if call.Meta.Name != seq[i] {
			return fmt.Errorf("Mismatched %s != %s", seq[i], call.Meta.Name)
		}
	}
	return nil
}

func TestParseTraceBasic(t *testing.T) {
	test := `open("file", O_CREAT|O_RDWR) = 3` + "\n" +
		`write(3, "somedata", 8) = 8`
	ctx := parseSingleTrace(t, test)
	p := ctx.Prog
	expectedSeq := []string{"mmap", "open", "write"}
	err := testMatchingCallSequence(p.Calls, expectedSeq)
	if err != nil {
		t.Fatalf("%s", err)
	}
	switch a := p.Calls[2].Args[0].(type) {
	case *prog.ResultArg:
	default:
		t.Fatalf("Expected result arg. Got: %s\n", a.Type().Name())
	}
}

func TestParseTraceInnerResource(t *testing.T) {
	test := `pipe([5,6]) = 0` + "\n" +
		`write(6, "\xff\xff\xfe\xff", 4) = 4`

	p := parseSingleTrace(t, test).Prog
	expectedSeq := []string{"mmap", "pipe", "write"}
	err := testMatchingCallSequence(p.Calls, expectedSeq)
	if err != nil {
		t.Fatalf("%s", err)
	}
	switch a := p.Calls[2].Args[0].(type) {
	case *prog.ResultArg:
	default:
		t.Fatalf("Expected result arg. Got: %s\n", a.Type().Name())
	}
}

func TestDistinguishResourceTypes(t *testing.T) {
	test := `inotify_init() = 2` + "\n" +
		`open("tmp", O_RDONLY|O_CLOEXEC) = 3` + "\n" +
		`inotify_add_watch(3, "\x2e", 0xfff) = 3` + "\n" +
		`write(3, "temp", 5) = 5` + "\n" +
		`inotify_rm_watch(2, 3) = 0`
	expected := []string{"mmap", "inotify_init", "open", "inotify_add_watch", "write", "inotify_rm_watch"}
	p := parseSingleTrace(t, test).Prog
	err := testMatchingCallSequence(p.Calls, expected)
	if err != nil {
		t.Fatalf("%s\n", err)
	}
	write := p.Calls[len(p.Calls)-2]
	inotifyRmWatch := p.Calls[len(p.Calls)-1]
	switch a := write.Args[0].Type().(type) {
	case *prog.ResourceType:
		if a.TypeName != "fd" {
			t.Fatalf("Expected first argument of write to have type fd. Got: %s", a.TypeName)
		}
	default:
		t.Fatalf("First argument of write is not resource type. Is: %s", a.Name())
	}
	switch a := inotifyRmWatch.Args[1].Type().(type) {
	case *prog.ResourceType:
		if a.TypeName != "inotifydesc" {
			t.Fatalf("Expected second argument of inotify_rm_watch to have type inoitfydesc. Got: %s", a.TypeName)
		}
	default:
		t.Fatalf("First argument of write is not resource type. Is: %s", a.Name())
	}
}

func TestSocketLevel(t *testing.T) {
	test := `socket(AF_UNIX, SOCK_STREAM, 0) = 3` + "\n" +
		`socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0) = 3` + "\n" +
		`socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) = 3` + "\n" +
		`socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0) = 3` + "\n"
	expected := []string{"socket$unix", "socket$unix", "socket$unix", "socket$unix"}
	p := parseSingleTrace(t, test).Prog
	err := testMatchingCallSequence(p.Calls, expected)
	if err != nil {
		t.Fatalf("%s\n", err)
	}
}

func TestIdentifySockaddrStorage(t *testing.T) {
	type callStorageParams struct {
		CallIdx   int
		ArgIdx    int
		FieldName string
	}
	test1 := `open("temp", O_WRONLY) = 3` + "\n" +
		`connect(3, {sa_family=AF_INET, sin_port=htons(37957), sin_addr=inet_addr("0.0.0.0")}, 16) = -1`
	test2 := `open("temp", O_WRONLY) = 3` + "\n" +
		`connect(6, {sa_family=AF_INET6, sin6_port=htons(8888), inet_pton(AF_INET6, "::1", &sin6_addr),` +
		`sin6_flowinfo=htonl(4286513152), sin6_scope_id=0}, 128) = 0`
	test3 := `open("temp", O_WRONLY) = 3` + "\n" +
		`connect(3, {sa_family=AF_UNIX, sun_path="temp"}, 110) = -1`
	test4 := `open("temp", O_WRONLY) = 3` + "\n" +
		`bind(5, {sa_family=AF_NETLINK, nl_pid=0, nl_groups=00000000}, 12)  = -1`
	tests := []string{test1, test2, test3, test4}
	expected := [][]string{
		{"mmap", "open", "connect"},
		{"mmap", "open", "connect"},
		{"mmap", "open", "connect"},
		{"mmap", "open", "bind"},
	}
	checkParams := []callStorageParams{
		{2, 1, "sockaddr_in"},
		{2, 1, "sockaddr_in6"},
		{2, 1, "sockaddr_un"},
		{2, 1, "sockaddr_nl"},
	}

	validator := func(arg prog.Arg, field string) error {
		var (
			storageArg *prog.UnionArg
			storagePtr *prog.PointerArg
			ok         bool
		)
		storagePtr = arg.(*prog.PointerArg)
		if storageArg, ok = storagePtr.Res.(*prog.UnionArg); !ok {
			t.Fatalf("Second argument not union. Type: %s", storagePtr.Res.Type().Name())
		}
		fieldName := storageArg.Option.Type().Name()
		if fieldName != field {
			return fmt.Errorf("Incorrect storage type. Expected %s != %s", field, fieldName)
		}
		return nil
	}

	for i, test := range tests {
		p := parseSingleTrace(t, test).Prog
		err := testMatchingCallSequence(p.Calls, expected[i])
		if err != nil {
			t.Fatalf("Failed to parse calls: %s", err)
		}
		param := checkParams[i]
		err = validator(p.Calls[param.CallIdx].Args[param.ArgIdx], param.FieldName)
		if err != nil {
			t.Fatalf("Failed to infer sockaddr union for test: %d with err: %s", i, err)
		}
	}
}

func TestIdentifyIfru(t *testing.T) {
	test := `socket(AF_PACKET, SOCK_RAW, 768)  = 3` + "\n" +
		`ioctl(3, SIOCGIFHWADDR, {ifr_name="\x6c\x6f", ifr_hwaddr=00:00:00:00:00:00}) = 0`
	tests := []string{test}
	expected := [][]string{
		{"mmap", "socket$packet", "ioctl$sock_ifreq"},
	}
	for i, test := range tests {
		p := parseSingleTrace(t, test).Prog
		err := testMatchingCallSequence(p.Calls, expected[i])
		if err != nil {
			t.Fatalf("error %s on test %d.", err, i)
		}
	}
}

func TestParseVariants(t *testing.T) {
	test1 := `socket(AF_UNIX, SOCK_STREAM, 0) = 3` + "\n" +
		`connect(3, {sa_family=AF_UNIX, sun_path="temp"}, 110) = -1 ENOENT (Bad file descriptor)`
	test2 := `socket(AF_UNIX, SOCK_STREAM, 0) = 3`
	test3 := `socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 5` + "\n" +
		`ioctl(5, FIONBIO, [1]) = 0`
	test4 := `socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3` + "\n" +
		`connect(3, {sa_family=AF_INET, sin_port=htons(37957), sin_addr=inet_addr("0.0.0.0")}, 16) = 0`
	test5 := `socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3` + "\n" +
		`setsockopt(3, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0`
	test6 := `9795  socket(AF_PACKET, SOCK_RAW, 768)  = 3` + "\n" +
		`9795  ioctl(3, SIOCGIFINDEX, {ifr_name="\x6c\x6f", }) = 0`
	test7 := `open("temp", O_WRONLY) = 3` + "\n" +
		`connect(3, {sa_family=AF_INET, sin_port=htons(37957), sin_addr=inet_addr("0.0.0.0")}, 16) = -1`
	tests := []string{test1, test2, test3, test4, test5, test6, test7}
	expected := [][]string{
		{"mmap", "socket$unix", "connect$unix"},
		{"socket$unix"},
		{"mmap", "socket$inet_tcp", "ioctl$int_in"},
		{"mmap", "socket$inet_tcp", "connect$inet"},
		{"mmap", "socket$inet_tcp", "setsockopt$sock_int"},
		// The 2018 descriptions had exactly one sock/SIOCGIFINDEX ioctl; the
		// current tree has several sharing (resource, cmd), and the first in
		// target.Syscalls wins. Upstream syz-trace2syz's own test expects the
		// same variant for this exact trace.
		{"mmap", "socket$packet", "ioctl$ifreq_SIOCGIFINDEX_batadv_hard"},
		{"mmap", "open", "connect"},
	}
	for i, test := range tests {
		p := parseSingleTrace(t, test).Prog
		err := testMatchingCallSequence(p.Calls, expected[i])
		if err != nil {
			t.Fatalf("error %s on test %d.", err, i)
		}
	}
}

func TestParseIPv4(t *testing.T) {
	test1 := `socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3` + "\n" +
		`connect(3, {sa_family=AF_INET, sin_port=htons(37957), sin_addr=inet_addr("0.0.0.0")}, 16) = 0`
	test2 := `socket(AF_INET, SOCK_STREAM, IPPROTO_IP) = 3` + "\n" +
		`connect(3, {sa_family=AF_INET, sin_port=htons(37957), sin_addr=inet_addr("127.0.0.1")}, 16) = 0`
	tests := []string{test1, test2}
	expected := [][]string{
		{"mmap", "socket$inet_tcp", "connect$inet"},
		{"mmap", "socket$inet_tcp", "connect$inet"},
	}
	expectedIps := []uint64{0x0, 0x7f000001}
	testIpv4 := func(expectedIp uint64, a prog.Arg, t *testing.T) {
		sockaddr, ok := a.(*prog.PointerArg).Res.(*prog.GroupArg)
		if !ok {
			t.Fatalf("%s", a.Type().Name())
		}
		ipv4Addr, ok := sockaddr.Inner[2].(*prog.UnionArg)
		if !ok {
			t.Fatalf("Expected 3rd argument to be unionArg. Got %s", sockaddr.Inner[2].Type().Name())
		}
		// FieldName() lived on the old TypeCommon; the modern API keeps the
		// per-field name on prog.Field, reachable via the union's selected index.
		optName := ipv4Addr.Type().(*prog.UnionType).Fields[ipv4Addr.Index].Name
		if !strings.Contains(optName, "rand") {
			t.Fatalf("Expected ip option to be random opt. Got: %s", optName)
		}
		ip, ok := ipv4Addr.Option.(*prog.ConstArg)
		if !ok {
			t.Fatalf("ipv4Addr option is not IntType")
		}
		if ip.Val != expectedIp {
			t.Fatalf("Parsed != Expected, %d != %d", ip.Val, expectedIp)
		}
	}
	for i, test := range tests {
		p := parseSingleTrace(t, test).Prog
		err := testMatchingCallSequence(p.Calls, expected[i])
		if err != nil {
			t.Fatalf("Failed test: %d with error: %s", i, err)
		}
		testIpv4(expectedIps[i], p.Calls[2].Args[1], t)
	}
}

// deviceOpenArgs returns the (id, flags) constants of the syz_open_dev call in
// p, whose argument order is (dev, id, flags).
func deviceOpenArgs(t *testing.T, p *prog.Prog) (int64, int64) {
	t.Helper()
	for _, call := range p.Calls {
		if call.Meta.CallName != "syz_open_dev" {
			continue
		}
		if len(call.Args) != 3 {
			t.Fatalf("syz_open_dev has %d args, want 3", len(call.Args))
		}
		id, ok := call.Args[1].(*prog.ConstArg)
		if !ok {
			t.Fatalf("id argument is %T, want const", call.Args[1])
		}
		flags, ok := call.Args[2].(*prog.ConstArg)
		if !ok {
			t.Fatalf("flags argument is %T, want const", call.Args[2])
		}
		return int64(id.Val), int64(flags.Val)
	}
	t.Fatal("no syz_open_dev call in program")
	return 0, 0
}

// TestNvidiaRMControlTypedVariants pins the NV_ESC_RM_CONTROL sub-command
// dispatch: every variant shares the same ioctl request, so the nested
// NVOS54::cmd value selects the typed description and its params block is
// bound field-by-field instead of staying a raw pointer.
func TestNvidiaRMControlTypedVariants(t *testing.T) {
	tests := []struct {
		name       string
		cmd        string
		params     string
		size       string
		wantCall   string
		wantFields int
		wantIndex  int
		wantValue  uint64
	}{
		{
			name:       "addr_space_type",
			cmd:        "0xd01",
			params:     "{h_object=0x2b, map_flags=0x0, addr_space_type=0x2}",
			size:       "0xc",
			wantCall:   "ioctl$NV_ESC_RM_CONTROL_CLIENT_GET_ADDR_SPACE_TYPE",
			wantFields: 3,
			wantIndex:  2,
			wantValue:  0x2,
		},
		{
			name:       "class_engineid",
			cmd:        "0x906f0101",
			params:     "{h_object=0x2b, class_engine_id=0x1, class_id=0x5, engine_id=0x2}",
			size:       "0x10",
			wantCall:   "ioctl$NV_ESC_RM_CONTROL_GET_CLASS_ENGINEID",
			wantFields: 4,
			wantIndex:  3,
			wantValue:  0x2,
		},
		{
			name:       "work_submit_token",
			cmd:        "0xc36f0108",
			params:     "{work_submit_token=0x77}",
			size:       "0x4",
			wantCall:   "ioctl$NV_ESC_RM_CONTROL_GPFIFO_GET_WORK_SUBMIT_TOKEN",
			wantFields: 1,
			wantIndex:  0,
			wantValue:  0x77,
		},
		{
			name:       "channellist",
			cmd:        "0x80170d",
			params:     "{num_channels=0x1, p_channel_handle_list=0x1, p_channel_list=0x2}",
			size:       "0x18",
			wantCall:   "ioctl$NV_ESC_RM_CONTROL_FIFO_GET_CHANNELLIST",
			wantFields: 4, // includes the 4-byte pad
			wantIndex:  0,
			wantValue:  0x1,
		},
		{
			name:       "ctx_buffer_size",
			cmd:        "0x20801218",
			params:     "{h_channel=0x2b, total_buffer_size=0x4000}",
			size:       "0x10",
			wantCall:   "ioctl$NV_ESC_RM_CONTROL_GR_GET_CTX_BUFFER_SIZE",
			wantFields: 3, // includes the 4-byte pad
			wantIndex:  2,
			wantValue:  0x4000,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			trace := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3` + "\n" +
				fmt.Sprintf(`ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=%s, flags=0x0, params=%s, params_size=%s, status=0}) = 0`,
					test.cmd, test.params, test.size)
			p := parseSingleTrace(t, trace).Prog
			expected := []string{"mmap", "syz_open_dev$nvidiactl", test.wantCall}
			if err := testMatchingCallSequence(p.Calls, expected); err != nil {
				t.Fatal(err)
			}
			ptr, ok := p.Calls[2].Args[2].(*prog.PointerArg)
			if !ok {
				t.Fatalf("argument 2 is %T, want pointer", p.Calls[2].Args[2])
			}
			outer, ok := ptr.Res.(*prog.GroupArg)
			if !ok {
				t.Fatalf("pointee is %T, want group", ptr.Res)
			}
			if len(outer.Inner) != 7 {
				t.Fatalf("nvos54 has %d fields, want 7", len(outer.Inner))
			}
			paramsPtr, ok := outer.Inner[4].(*prog.PointerArg)
			if !ok {
				t.Fatalf("params is %T, want pointer", outer.Inner[4])
			}
			params, ok := paramsPtr.Res.(*prog.GroupArg)
			if !ok {
				t.Fatalf("params pointee is %T, want group", paramsPtr.Res)
			}
			if len(params.Inner) != test.wantFields {
				t.Fatalf("params has %d fields, want %d", len(params.Inner), test.wantFields)
			}
			if got := params.Inner[test.wantIndex].(*prog.ConstArg).Val; got != test.wantValue {
				t.Errorf("params[%d] = %#x, want %#x", test.wantIndex, got, test.wantValue)
			}
		})
	}
}

// TestNvidiaRMControlTypedParamsSize checks that the typed variant's
// paramsSize is derived from the params struct, so the driver receives the
// SDK sizeof instead of the traced pointer's former byte-array size.
func TestNvidiaRMControlTypedParamsSize(t *testing.T) {
	trace := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3` + "\n" +
		`ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x20801218, flags=0x0, params={h_channel=0x2b, total_buffer_size=0x4000}, params_size=0x10, status=0}) = 0`
	p := parseSingleTrace(t, trace).Prog
	ptr := p.Calls[2].Args[2].(*prog.PointerArg)
	outer := ptr.Res.(*prog.GroupArg)
	if got := outer.Inner[5].(*prog.ConstArg).Val; got != 16 {
		t.Errorf("paramsSize = %d, want 16", got)
	}
}

// TestNvidiaHandleResourceDataflow pins C7's handle chaining: NV_ESC_RM_ALLOC
// returns the client handle in the hObjectNew output field, and the later
// NV_ESC_RM_CONTROL whose h_client/h_object carry the same traced value must
// reference that field instead of copying the constant.  syzkaller copies the
// field out after the alloc call, so the fuzzer passes the driver-assigned
// handle without an executor helper.
func TestNvidiaHandleResourceDataflow(t *testing.T) {
	trace := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3` + "\n" +
		`ioctl(3, NV_ESC_RM_ALLOC, {h_root=0, h_object_parent=0, h_object_new=0xc1d00019, h_class=0x41, p_alloc_parms=0, p_rights_requested=0, params_size=0, flags=0, status=0}) = 0` + "\n" +
		`ioctl(3, NV_ESC_RM_CONTROL, {h_client=0xc1d00019, h_object=0xc1d00019, cmd=0x101, flags=0, params=0x7ffd00000000, params_size=0x28, status=0}) = 0`
	p := parseSingleTrace(t, trace).Prog
	var alloc, ctrl *prog.Call
	for _, call := range p.Calls {
		switch call.Meta.Name {
		case "ioctl$NV_ESC_RM_ALLOC":
			alloc = call
		case "ioctl$NV_ESC_RM_CONTROL":
			ctrl = call
		}
	}
	if alloc == nil || ctrl == nil {
		t.Fatalf("missing alloc (%v) or control (%v) call", alloc != nil, ctrl != nil)
	}
	allocFields := alloc.Args[2].(*prog.PointerArg).Res.(*prog.GroupArg).Inner
	hNew, ok := allocFields[2].(*prog.ResultArg)
	if !ok {
		t.Fatalf("hObjectNew is %T, want result", allocFields[2])
	}
	if hNew.Dir() != prog.DirInOut || hNew.Res != nil {
		t.Fatalf("hObjectNew direction=%v Res=%v, want an inout resource producer", hNew.Dir(), hNew.Res)
	}
	ctrlFields := ctrl.Args[2].(*prog.PointerArg).Res.(*prog.GroupArg).Inner
	for _, idx := range []int{0, 1} { // hClient, hObject
		arg, ok := ctrlFields[idx].(*prog.ResultArg)
		if !ok {
			t.Fatalf("control field %d is %T, want result", idx, ctrlFields[idx])
		}
		if arg.Res != hNew {
			t.Errorf("control field %d does not reference the alloc hObjectNew field", idx)
		}
	}
}

// TestNvidiaRMControlUnmodelledStaysGeneric keeps the fallback: a cmd without
// a typed slice must remain ioctl$NV_ESC_RM_CONTROL with the raw pointer.
func TestNvidiaRMControlUnmodelledStaysGeneric(t *testing.T) {
	trace := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x63\x74\x6c", O_RDWR) = 3` + "\n" +
		`ioctl(3, NV_ESC_RM_CONTROL, {h_client=0x2b, h_object=0x2b, cmd=0x101, flags=0x0, params=0x7ffd00000000, params_size=0x28, status=0}) = 0`
	p := parseSingleTrace(t, trace).Prog
	if got, want := p.Calls[len(p.Calls)-1].Meta.Name, "ioctl$NV_ESC_RM_CONTROL"; got != want {
		t.Fatalf("selected %q, want %q", got, want)
	}
}

// TestNvidiaUVMDestroyRangeGroup pins the value-based match for the UVM
// command that used to fall through as a raw _IOC(0,0,0x18,0).
func TestNvidiaUVMDestroyRangeGroup(t *testing.T) {
	// The raw _IOC form exercises value matching; the symbolic form is what the
	// rebuilt strace now emits and also requires the constant in the description.
	for _, cmd := range []string{"24", "UVM_DESTROY_RANGE_GROUP"} {
		t.Run(cmd, func(t *testing.T) {
			test := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x2d\x75\x76\x6d", O_RDWR) = 3` + "\n" +
				fmt.Sprintf(`ioctl(3, %s, {range_group_handle=0x1234, rm_status=0}) = 0`, cmd)
			p := parseSingleTrace(t, test).Prog
			expected := []string{"mmap", "syz_open_dev$nvidia_uvm", "ioctl$UVM_DESTROY_RANGE_GROUP"}
			if err := testMatchingCallSequence(p.Calls, expected); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// TestNvidiaUVMUUIDArrayBinding pins the field binding of UVM_MIGRATE, whose
// second field is the 16-byte NvProcessorUuid.  A UUID is described as
// array[int8, 16], which the compiler turns into a buffer, while strace prints
// it as [0x10, 0x11, ...].  Before genBuffer handled a bracketed group the
// buffer fell back to its default, so every migrated seed carried an all-zero
// UUID even though the trace had the real one.
func TestNvidiaUVMUUIDArrayBinding(t *testing.T) {
	test := `openat(AT_FDCWD, "\x2f\x64\x65\x76\x2f\x6e\x76\x69\x64\x69\x61\x2d\x75\x76\x6d", O_RDWR) = 3` + "\n" +
		`ioctl(3, UVM_MIGRATE, {base=0xf000, length=0x10000, destination_uuid=[0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f], flags=0x1, semaphore_address=0x1234, semaphore_payload=0x77, cpu_numa_node=0xffffffffffffffff, user_space_start=0x1, user_space_length=0x2, rm_status=0xa}) = 0`
	p := parseSingleTrace(t, test).Prog
	expected := []string{"mmap", "syz_open_dev$nvidia_uvm", "ioctl$UVM_MIGRATE"}
	if err := testMatchingCallSequence(p.Calls, expected); err != nil {
		t.Fatal(err)
	}

	ptr, ok := p.Calls[2].Args[2].(*prog.PointerArg)
	if !ok {
		t.Fatalf("argument 2 is %T, want pointer", p.Calls[2].Args[2])
	}
	params, ok := ptr.Res.(*prog.GroupArg)
	if !ok {
		t.Fatalf("pointee is %T, want group", ptr.Res)
	}
	if len(params.Inner) != 12 {
		t.Fatalf("uvm_migrate_params has %d fields, want 12", len(params.Inner))
	}
	uuid, ok := params.Inner[2].(*prog.DataArg)
	if !ok {
		t.Fatalf("destination_uuid is %T, want data", params.Inner[2])
	}
	want := []byte{0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17,
		0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f}
	if got := uuid.Data(); !bytes.Equal(got, want) {
		t.Errorf("destination_uuid = % x, want % x", got, want)
	}
	if got := params.Inner[5].(*prog.ConstArg).Val; got != 0x1234 {
		t.Errorf("semaphore_address = %#x, want 0x1234 (field shifted by a dropped UUID?)", got)
	}
	if got := params.Inner[10].(*prog.ConstArg).Val; got != 0xa {
		t.Errorf("rm_status = %#x, want 0xa", got)
	}
}

// TestOpenDevBinding pins that a device open becomes syz_open_dev$<dev> with the
// device index captured from the path and the open mode in the flags slot, for
// both open() and openat(). The open() arity matters: syz_open_dev takes
// (dev, id, flags) while open() traces (path, flags), so a rewrite that keeps
// the source arity puts the open mode into the id slot and leaves flags at 0,
// which is exactly the device index the executor then opens.
func TestOpenDevBinding(t *testing.T) {
	tests := []struct {
		trace    string
		callName string
		id       int64
		flags    int64
	}{
		{`open("/dev/nvidia3", O_WRONLY) = 3`, "syz_open_dev$nvidia", 3, 1},
		{`open("/dev/nvidia7", O_RDONLY) = 3`, "syz_open_dev$nvidia", 7, 0},
		{`open("/dev/nvidia0", O_RDWR) = 3`, "syz_open_dev$nvidia", 0, 2},
		{`open("/dev/nvidiactl", O_RDWR) = 3`, "syz_open_dev$nvidiactl", 0, 2},
		{`openat(AT_FDCWD, "/dev/nvidia4", O_WRONLY) = 3`, "syz_open_dev$nvidia", 4, 1},
		{`openat(9, "/dev/nvidiactl", O_RDONLY) = 5`, "syz_open_dev$nvidiactl", 0, 0},
	}
	for _, test := range tests {
		p := parseSingleTrace(t, test.trace).Prog
		var got string
		for _, call := range p.Calls {
			if call.Meta.CallName == "syz_open_dev" {
				got = call.Meta.Name
			}
		}
		if got != test.callName {
			t.Errorf("%q: bound to %q, want %q", test.trace, got, test.callName)
			continue
		}
		id, flags := deviceOpenArgs(t, p)
		if id != test.id || flags != test.flags {
			t.Errorf("%q: (id, flags) = (%d, %d), want (%d, %d)",
				test.trace, id, flags, test.id, test.flags)
		}
	}
}

// TestPathArgIndexCoversAbsolutePathCalls pins the calls whose path argument
// syzkaller validates. The mps trace's server subtree calls statfs and mknodat
// with absolute paths; missing either entry makes the whole converted program
// unloadable ("escaping filename").
func TestPathArgIndexCoversAbsolutePathCalls(t *testing.T) {
	cases := map[string]int{
		"open": 0, "statfs": 0, "statfs64": 0, "statx": 0, "mknod": 0,
		"execve": 0, "symlink": 1, "openat": 1, "mknodat": 1, "utimensat": 1,
		"ioctl": -1, "write": -1,
	}
	for call, want := range cases {
		if got := pathArgIndex(call); got != want {
			t.Errorf("pathArgIndex(%q) = %d, want %d", call, got, want)
		}
	}
}
