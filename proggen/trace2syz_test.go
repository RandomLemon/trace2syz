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
