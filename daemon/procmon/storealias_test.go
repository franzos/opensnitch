package procmon

import (
	"crypto/md5"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evilsocket/opensnitch/daemon/ui/protocol"
	"golang.org/x/sys/unix"
)

const aliasHelperEnv = "OPENSNITCH_ALIAS_HELPER"

// TestHelperProcess is the process the alias tests run from fixture stores.
func TestHelperProcess(t *testing.T) {
	if os.Getenv(aliasHelperEnv) != "1" {
		return
	}
	os.Stdout.Write([]byte{1})
	io.Copy(io.Discard, os.Stdin)
	os.Exit(0)
}

const helperItem = "store/aaaa-helper-1.0/bin/helper"

type aliasFixture struct {
	t    *testing.T
	root string
}

// The fixture root is symlink-resolved because /proc/<pid>/exe is.
func newAliasFixture(t *testing.T) *aliasFixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	f := &aliasFixture{t: t, root: root}
	t.Cleanup(func() { storeAlias.Store(nil) })
	f.copyBinary(helperItem, nil)
	f.link("profiles/system/bin/helper", f.path(helperItem))
	return f
}

func (f *aliasFixture) path(rel string) string {
	return filepath.Join(f.root, rel)
}

func (f *aliasFixture) copyBinary(rel string, extra []byte) string {
	f.t.Helper()
	self, err := os.Executable()
	if err != nil {
		f.t.Fatal(err)
	}
	src, err := os.Open(self)
	if err != nil {
		f.t.Fatal(err)
	}
	defer src.Close()
	dst := f.path(rel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		f.t.Fatal(err)
	}
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o755)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := io.Copy(out, src); err != nil {
		f.t.Fatal(err)
	}
	if _, err := out.Write(extra); err != nil {
		f.t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		f.t.Fatal(err)
	}
	return dst
}

func (f *aliasFixture) link(rel, target string) string {
	f.t.Helper()
	p := f.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		f.t.Fatal(err)
	}
	if err := os.Symlink(target, p); err != nil {
		f.t.Fatal(err)
	}
	return p
}

// Profiles are relative to the fixture root unless they start with %.
func (f *aliasFixture) configure(profiles ...string) {
	f.t.Helper()
	var abs []string
	for _, p := range profiles {
		if !strings.HasPrefix(p, "%") {
			p = f.path(p)
		}
		abs = append(abs, p)
	}
	SetStoreAliasConfig(StoreAliasConfig{StoreDir: f.path("store"), Profiles: abs})
	if storeAlias.Load() == nil {
		f.t.Fatal("rule set not published")
	}
}

// start runs the helper from bin and returns its pid; it exits on cleanup.
func (f *aliasFixture) start(bin string) int {
	f.t.Helper()
	cmd := exec.Command(bin, "-test.run=^TestHelperProcess$")
	// the race runtime sleeps 1s at exit by default
	cmd.Env = append(os.Environ(), aliasHelperEnv+"=1", "GORACE=atexit_sleep_ms=0")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		f.t.Fatal(err)
	}
	ready, w, err := os.Pipe()
	if err != nil {
		f.t.Fatal(err)
	}
	cmd.Stdout = w
	err = cmd.Start()
	w.Close()
	if err != nil {
		ready.Close()
		if errors.Is(err, fs.ErrPermission) {
			f.t.Skipf("cannot execute from %s (noexec?): %v", f.root, err)
		}
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		stdin.Close()
		cmd.Wait()
		ready.Close()
	})
	pid := cmd.Process.Pid
	// under load /proc/<pid>/exe can still show the parent's image after Start returns
	ready.SetReadDeadline(time.Now().Add(30 * time.Second))
	if _, err := io.ReadFull(ready, make([]byte, 1)); err != nil {
		f.t.Fatalf("helper %d not ready: %v", pid, err)
	}
	link, err := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil {
		f.t.Skipf("no access to /proc/%d/exe: %v", pid, err)
	}
	if link != bin {
		f.t.Fatalf("/proc/%d/exe = %s, want %s", pid, link, bin)
	}
	return pid
}

func aliasProc(pid int, path string) *Process {
	p := NewProcessEmpty(pid, "helper")
	p.SetPath(path)
	return p
}

func assertAliased(t *testing.T, p *Process, want, store string) {
	t.Helper()
	if p.Path != want || p.storePath != store || p.imagePath() != store {
		t.Fatalf("got Path %q storePath %q imagePath %q, want Path %q storePath %q", p.Path, p.storePath, p.imagePath(), want, store)
	}
}

func assertRaw(t *testing.T, p *Process, want string) {
	t.Helper()
	if p.Path != want || p.storePath != "" || p.imagePath() != want {
		t.Fatalf("got Path %q storePath %q imagePath %q, want unaliased %q", p.Path, p.storePath, p.imagePath(), want)
	}
}

// fakeAliasUser knows only the current uid and counts its calls.
func fakeAliasUser(t *testing.T, name, home string, fail *atomic.Bool) *atomic.Int32 {
	t.Helper()
	var calls atomic.Int32
	orig := lookupAliasUser
	lookupAliasUser = func(uid uint32) (string, string, error) {
		calls.Add(1)
		if fail != nil && fail.Load() {
			return "", "", errors.New("lookup failed")
		}
		if uid != uint32(os.Getuid()) {
			return "", "", fmt.Errorf("unexpected uid %d", uid)
		}
		return name, home, nil
	}
	t.Cleanup(func() { lookupAliasUser = orig })
	return &calls
}

func TestAliasResolveRules(t *testing.T) {
	guix, nix := storeAliasPresets[0], storeAliasPresets[1]
	for _, r := range storeAliasPresets {
		if strings.Contains(r.profiles[0], "%") {
			t.Errorf("preset %s: first profile %s is not the system profile", r.store, r.profiles[0])
		}
	}
	tests := []struct {
		name string
		cfg  StoreAliasConfig
		dirs []string
		want []aliasRule
	}{
		{"guix only", StoreAliasConfig{}, []string{"/gnu/store"}, []aliasRule{guix}},
		{"nix only", StoreAliasConfig{}, []string{"/nix/store"}, []aliasRule{nix}},
		{"both", StoreAliasConfig{}, []string{"/nix/store", "/gnu/store"}, []aliasRule{guix, nix}},
		{"neither", StoreAliasConfig{}, nil, nil},
		{"override", StoreAliasConfig{StoreDir: "/s/", Profiles: []string{"/p", "/u/%u"}}, []string{"/gnu/store"}, []aliasRule{{store: "/s", profiles: []string{"/p", "/u/%u"}}}},
		{"override without profiles", StoreAliasConfig{StoreDir: "/s"}, []string{"/gnu/store"}, nil},
		{
			"override drops invalid profiles",
			StoreAliasConfig{StoreDir: "/s", Profiles: []string{"/p", "rel", "/q/", "/a//b", "/a/../b", "%h/.p", "/u/%u", "%u/x", "/a/%h", ""}},
			nil,
			[]aliasRule{{store: "/s", profiles: []string{"/p", "%h/.p", "/u/%u"}}},
		},
		{"override only invalid profiles", StoreAliasConfig{StoreDir: "/s", Profiles: []string{"rel", "/q/", "%u"}}, nil, nil},
		{"override relative", StoreAliasConfig{StoreDir: "s", Profiles: []string{"/p"}}, []string{"/gnu/store"}, nil},
		{"override root", StoreAliasConfig{StoreDir: "/", Profiles: []string{"/p"}}, []string{"/gnu/store"}, nil},
		{"profiles without store dir", StoreAliasConfig{Profiles: []string{"/p"}}, []string{"/gnu/store"}, []aliasRule{guix}},
		{"disabled", StoreAliasConfig{Disabled: true}, []string{"/gnu/store", "/nix/store"}, nil},
		{"disabled with override", StoreAliasConfig{Disabled: true, StoreDir: "/s", Profiles: []string{"/p"}}, nil, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			isDir := func(p string) bool {
				for _, d := range tt.dirs {
					if d == p {
						return true
					}
				}
				return false
			}
			if got := resolveAliasRules(tt.cfg, isDir); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("resolveAliasRules(%+v) = %+v, want %+v", tt.cfg, got, tt.want)
			}
		})
	}
}

func TestAliasOffByDefault(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	assertRaw(t, aliasProc(pid, bin), bin)
	f.configure("profiles/system")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasSystemProfile(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")
	p := aliasProc(pid, bin)
	assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	if want := fmt.Sprintf("/proc/%d/root%s", pid, bin); p.RealPath != want {
		t.Errorf("RealPath = %q, want %q", p.RealPath, want)
	}
}

func TestAliasFirstProfileWins(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	f.link("profiles/a/bin/helper", bin)
	f.link("profiles/b/bin/helper", bin)
	pid := f.start(bin)

	f.configure("profiles/missing", "profiles/a", "profiles/b")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/a/bin/helper"), bin)
	f.configure("profiles/b", "profiles/a")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/b/bin/helper"), bin)
}

func TestAliasNoMatch(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	f.link("profiles/other/bin/other", bin)
	pid := f.start(bin)

	f.configure("profiles/other")
	assertRaw(t, aliasProc(pid, bin), bin)
	f.configure("profiles/system")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasPrefixBoundary(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	evil := f.copyBinary("store-evil/xxxx-helper-1.0/bin/helper", nil)
	// entries for both <relpath> and the relpath a missing "/" boundary would produce
	f.link("profiles/evil/bin/helper", evil)
	f.link("profiles/evil/xxxx-helper-1.0/bin/helper", evil)
	f.configure("profiles/evil", "profiles/system")

	assertRaw(t, aliasProc(f.start(evil), evil), evil)
	assertAliased(t, aliasProc(f.start(bin), bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasMalformedPaths(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	fileItem := f.copyBinary("store/cccc-tool", nil)
	// a profile that is itself the store item: empty relpath must not alias it
	f.link("profiles/filetool", fileItem)
	f.configure("profiles/filetool", "profiles/system")

	pid := f.start(bin)
	for _, path := range []string{
		f.root + "/store/aaaa-helper-1.0/bin/./helper",
		f.root + "/store/aaaa-helper-1.0//bin/helper",
		f.root + "/store/aaaa-helper-1.0/bin/../bin/helper",
		f.root + "/store//aaaa-helper-1.0/bin/helper",
	} {
		t.Run(path, func(t *testing.T) {
			assertRaw(t, aliasProc(pid, path), path)
		})
	}
	t.Run("empty relpath", func(t *testing.T) {
		assertRaw(t, aliasProc(f.start(fileItem), fileItem), fileItem)
	})
	t.Run("control", func(t *testing.T) {
		assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)
	})
}

func TestAliasHardlinkOtherItem(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	hard := f.path("store/dddd-helper-1.0/bin/helper")
	if err := os.MkdirAll(filepath.Dir(hard), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(bin, hard); err != nil {
		t.Skipf("hardlinks unsupported in %s: %v", f.root, err)
	}
	a, _ := os.Stat(bin)
	b, _ := os.Stat(hard)
	if !os.SameFile(a, b) {
		t.Fatal("hardlink is not the same file")
	}
	f.configure("profiles/system")

	assertRaw(t, aliasProc(f.start(hard), hard), hard)
	assertAliased(t, aliasProc(f.start(bin), bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasSameNameOtherContent(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	other := f.copyBinary("store/eeee-helper-1.0/bin/helper", []byte("other"))
	f.configure("profiles/system")

	assertRaw(t, aliasProc(f.start(other), other), other)
	assertAliased(t, aliasProc(f.start(bin), bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasReplacedBinary(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)

	// the profile still resolves to the store path, but that path is no longer /proc/<pid>/exe
	repl := f.copyBinary("replacement", []byte("other"))
	if err := os.Rename(repl, bin); err != nil {
		t.Fatal(err)
	}
	assertRaw(t, aliasProc(pid, bin), bin)
}

func TestAliasPerUser(t *testing.T) {
	t.Run("other user", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		fakeAliasUser(t, "alice", f.path("home/alice"), nil)
		f.link("peruser/bob/profile/bin/helper", bin)
		pid := f.start(bin)

		f.configure("peruser/%u/profile")
		assertRaw(t, aliasProc(pid, bin), bin)
		f.link("peruser/alice/profile/bin/helper", bin)
		f.configure("peruser/%u/profile")
		assertAliased(t, aliasProc(pid, bin), f.path("peruser/alice/profile/bin/helper"), bin)
	})

	t.Run("home", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		fakeAliasUser(t, "alice", f.path("home/alice"), nil)
		f.link("home/alice/.profile/bin/helper", bin)
		f.configure("peruser/%u/profile", "%h/.profile")
		assertAliased(t, aliasProc(f.start(bin), bin), f.path("home/alice/.profile/bin/helper"), bin)
	})

	t.Run("invalid passwd entry", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		f.link("peruser/x/y/profile/bin/helper", bin)
		f.link("home/alice/.profile/bin/helper", bin)
		pid := f.start(bin)

		fakeAliasUser(t, "x/y", f.path("home")+"/../home/alice", nil)
		f.configure("peruser/%u/profile", "%h/.profile")
		assertRaw(t, aliasProc(pid, bin), bin)
		fakeAliasUser(t, "..", "/", nil)
		f.configure("peruser/x/%u/x/y/profile")
		assertRaw(t, aliasProc(pid, bin), bin)

		f.link("peruser/alice/profile/bin/helper", bin)
		fakeAliasUser(t, "alice", "home/rel", nil)
		f.configure("peruser/%u/profile")
		assertAliased(t, aliasProc(pid, bin), f.path("peruser/alice/profile/bin/helper"), bin)
	})

	t.Run("placeholder in user name", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		home := f.path("home/alice")
		// where a second expansion pass would land
		f.link("peruser/a"+home+"/profile/bin/helper", bin)
		f.link("peruser/a%h/profile/bin/helper", bin)
		fakeAliasUser(t, "a%h", home, nil)
		f.configure("peruser/%u/profile")
		assertAliased(t, aliasProc(f.start(bin), bin), f.path("peruser/a%h/profile/bin/helper"), bin)
	})

	t.Run("uid from process owner", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		f.link("peruser/alice/profile/bin/helper", bin)
		f.link("peruser/carol/profile/bin/helper", bin)
		self := uint32(os.Getuid())
		other := self + 4242
		orig := lookupAliasUser
		lookupAliasUser = func(uid uint32) (string, string, error) {
			switch uid {
			case self:
				return "alice", "/home/alice", nil
			case other:
				return "carol", "/home/carol", nil
			}
			return "", "", fmt.Errorf("unexpected uid %d", uid)
		}
		t.Cleanup(func() { lookupAliasUser = orig })
		pid := f.start(bin)

		f.configure("peruser/%u/profile")
		assertAliased(t, aliasProc(pid, bin), f.path("peruser/alice/profile/bin/helper"), bin)

		origOwner := aliasProcOwner
		aliasProcOwner = func(path string) (uint32, error) {
			if path != fmt.Sprintf("/proc/%d", pid) {
				return 0, fmt.Errorf("unexpected path %s", path)
			}
			return other, nil
		}
		t.Cleanup(func() { aliasProcOwner = origOwner })
		f.configure("peruser/%u/profile")
		assertAliased(t, aliasProc(pid, bin), f.path("peruser/carol/profile/bin/helper"), bin)
	})

	t.Run("lookup error", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		f.link("peruser/alice/profile/bin/helper", bin)
		var fail atomic.Bool
		fail.Store(true)
		calls := fakeAliasUser(t, "alice", f.path("home/alice"), &fail)
		pid := f.start(bin)

		f.configure("peruser/%u/profile", "profiles/system")
		assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)

		f.configure("peruser/%u/profile")
		assertRaw(t, aliasProc(pid, bin), bin)
		fail.Store(false)
		assertAliased(t, aliasProc(pid, bin), f.path("peruser/alice/profile/bin/helper"), bin)
		if n := calls.Load(); n != 3 {
			t.Errorf("lookups = %d, want 3", n)
		}
	})

	t.Run("one lookup per uid", func(t *testing.T) {
		f := newAliasFixture(t)
		bin := f.path(helperItem)
		f.link("peruser/alice/profile/bin/helper", bin)
		calls := fakeAliasUser(t, "alice", f.path("home/alice"), nil)
		f.configure("peruser/%u/profile")

		want := f.path("peruser/alice/profile/bin/helper")
		assertAliased(t, aliasProc(f.start(bin), bin), want, bin)
		assertAliased(t, aliasProc(f.start(bin), bin), want, bin)
		if n := calls.Load(); n != 1 {
			t.Errorf("lookups = %d, want 1", n)
		}
	})
}

func TestAliasDisabledConfig(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)

	SetStoreAliasConfig(StoreAliasConfig{Disabled: true, StoreDir: f.path("store"), Profiles: []string{f.path("profiles/system")}})
	assertRaw(t, aliasProc(pid, bin), bin)
	f.configure("profiles/system")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasNonStoreProcess(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	outside := f.copyBinary("opt/helper/bin/helper", nil)
	f.link("profiles/system/bin/outside", outside)
	f.configure("profiles/system")

	assertRaw(t, aliasProc(f.start(outside), outside), outside)
	assertAliased(t, aliasProc(f.start(bin), bin), f.path("profiles/system/bin/helper"), bin)
}

func TestAliasRelativePath(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")

	p := aliasProc(pid, "helper")
	assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	if want := fmt.Sprintf("/proc/%d/root%s", pid, bin); p.RealPath != want {
		t.Errorf("RealPath = %q, want %q", p.RealPath, want)
	}
}

func TestAliasReadPathEmpty(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")

	p := NewProcessEmpty(pid, "helper")
	if err := p.ReadPath(); err != nil {
		t.Fatal(err)
	}
	want := f.path("profiles/system/bin/helper")
	assertAliased(t, p, want, bin)
	if want := fmt.Sprintf("/proc/%d/root%s", pid, bin); p.RealPath != want {
		t.Errorf("RealPath = %q, want %q", p.RealPath, want)
	}
	if err := p.ReadPath(); err != nil {
		t.Fatal(err)
	}
	assertAliased(t, p, want, bin)
}

func TestAliasCacheSameProcess(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	other := f.copyBinary("store/eeee-helper-1.0/bin/helper", []byte("other"))
	pid := f.start(bin)
	f.configure("profiles/system")

	cached := aliasProc(pid, bin)
	assertAliased(t, cached, f.path("profiles/system/bin/helper"), bin)
	cached.Checksums[HashMD5] = "00"
	cached.Tree = append(cached.Tree, nil)

	storeAlias.Store(nil)
	raw := aliasProc(pid, bin)
	assertRaw(t, raw, bin)

	var e EventsStore
	if e.needsUpdate(cached, raw) {
		t.Error("aliased and raw process for the same binary treated as different")
	}
	if !e.needsUpdate(cached, aliasProc(pid, other)) {
		t.Error("process with another binary treated as the same")
	}
}

func TestAliasDeletedSuffix(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")
	assertAliased(t, aliasProc(pid, bin+" (deleted)"), f.path("profiles/system/bin/helper"), bin)

	repl := f.copyBinary("replacement", []byte("other"))
	if err := os.Rename(repl, bin); err != nil {
		t.Fatal(err)
	}
	assertRaw(t, aliasProc(pid, bin+" (deleted)"), bin)
}

// NewEventsStore swaps the global ticker that the cache monitor goroutine reads.
func newAliasEventsStore() *EventsStore {
	return &EventsStore{
		mu:         &sync.RWMutex{},
		checksums:  make(map[string]uint),
		eventByPID: make(map[int]ExecEventItem),
	}
}

func TestAliasCacheUpdateItem(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	otherBin := f.copyBinary("store/eeee-helper-1.0/bin/helper", []byte("other"))
	pid := f.start(bin)
	f.configure("profiles/system")

	aliased := aliasProc(pid, bin)
	assertAliased(t, aliased, f.path("profiles/system/bin/helper"), bin)
	aliased.Starttime = 200
	storeAlias.Store(nil)
	raw := aliasProc(pid, bin)
	raw.Starttime = 100
	other := aliasProc(pid, otherBin)
	other.Starttime = 100

	e := newAliasEventsStore()
	e.UpdateItem(aliased)
	e.UpdateItem(raw)
	if got := e.eventByPID[pid].Proc.Path; got != raw.Path {
		t.Errorf("older event for the same binary not applied: cached %s, want %s", got, raw.Path)
	}

	e.UpdateItem(aliased)
	e.UpdateItem(other)
	if got := e.eventByPID[pid].Proc.Path; got != aliased.Path {
		t.Errorf("older event for another binary replaced newer: cached %s, want %s", got, aliased.Path)
	}
}

func TestAliasCacheUpdate(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	otherBin := f.copyBinary("store/eeee-helper-1.0/bin/helper", []byte("other"))
	pid := f.start(bin)
	f.configure("profiles/system")

	aliased := aliasProc(pid, bin)
	assertAliased(t, aliased, f.path("profiles/system/bin/helper"), bin)
	aliased.Tree = append(aliased.Tree, &protocol.StringInt{Key: aliased.Path, Value: uint32(pid)})
	storeAlias.Store(nil)
	raw := aliasProc(pid, bin)
	other := aliasProc(pid, otherBin)

	e := newAliasEventsStore()
	e.Update(aliased, raw)
	if raw.PPID != 0 || raw.Parent != nil {
		t.Errorf("same binary replaced: PPID %d, Parent %v", raw.PPID, raw.Parent)
	}
	e.Update(aliased, other)
	if other.PPID != pid || other.Parent != aliased {
		t.Errorf("other binary not replaced: PPID %d, Parent %v", other.PPID, other.Parent)
	}
}

func TestAliasSymlinkChain(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	// the profile entry plus 41 chain links exceed the kernel's 40
	head := bin
	for i := 41; i >= 1; i-- {
		head = f.link(fmt.Sprintf("chain/long%d", i), head)
	}
	long := f.link("profiles/long/bin/helper", head)
	short := f.link("chain/short2", bin)
	short = f.link("chain/short1", short)
	f.link("profiles/short/bin/helper", short)

	if got, err := filepath.EvalSymlinks(long); err != nil || got != bin {
		t.Fatalf("EvalSymlinks(%s) = %q, %v; want %s", long, got, err, bin)
	}
	fd, err := unix.Open(long, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err == nil {
		unix.Close(fd)
	}
	if !errors.Is(err, unix.ELOOP) {
		t.Fatalf("open %s: %v, want ELOOP", long, err)
	}

	pid := f.start(bin)
	f.configure("profiles/long")
	assertRaw(t, aliasProc(pid, bin), bin)
	f.configure("profiles/long", "profiles/short")
	assertAliased(t, aliasProc(pid, bin), f.path("profiles/short/bin/helper"), bin)
}

func TestAliasFIFO(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	direct := f.path("profiles/fifo/bin/helper")
	if err := os.MkdirAll(filepath.Dir(direct), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := unix.Mkfifo(direct, 0o644); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	target := f.path("store/ffff-fifo")
	if err := unix.Mkfifo(target, 0o644); err != nil {
		t.Fatal(err)
	}
	f.link("profiles/fifolink/bin/helper", target)
	pid := f.start(bin)
	f.configure("profiles/fifo", "profiles/fifolink", "profiles/system")

	done := make(chan *Process, 1)
	go func() { done <- aliasProc(pid, bin) }()
	select {
	case p := <-done:
		assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	case <-time.After(5 * time.Second):
		t.Fatal("alias attempt blocked on a FIFO")
	}
}

func countFDs(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	return len(entries)
}

func TestAliasNoFDLeak(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	other := f.copyBinary("store/eeee-helper-1.0/bin/helper", []byte("other"))
	f.link("profiles/other/bin/helper", other)
	pid := f.start(bin)
	f.configure("profiles/missing", "profiles/other", "profiles/system")

	before := countFDs(t)
	for range 20 {
		assertAliased(t, aliasProc(pid, bin), f.path("profiles/system/bin/helper"), bin)
		// resolves through profiles/other, but is not /proc/<pid>/exe
		assertRaw(t, aliasProc(pid, other), other)
	}
	if after := countFDs(t); after != before {
		t.Errorf("open fds: %d before, %d after", before, after)
	}
}

func TestAliasSetPathAgain(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")

	p := aliasProc(pid, bin)
	assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	outside := f.path("opt/other")
	p.SetPath(outside)
	assertRaw(t, p, outside)
}

func TestAliasDumpImage(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")

	p := aliasProc(pid, bin)
	assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	maps, err := os.ReadFile(p.pathMaps)
	if err != nil {
		t.Skipf("%s not readable: %v", p.pathMaps, err)
	}
	if !strings.Contains(string(maps), bin) || strings.Contains(string(maps), p.Path) {
		t.Fatalf("%s should map %s and not %s", p.pathMaps, bin, p.Path)
	}

	// readMem returns nil on success, so a matched mapping is only visible as a failed read
	p.pathMem = f.path("empty-mem")
	if err := os.WriteFile(p.pathMem, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := p.dumpFileImage(p.Path); err != nil {
		t.Fatalf("dumpFileImage(%s) matched a mapping: %v", p.Path, err)
	}
	if _, err := p.DumpImage(); err == nil {
		t.Error("DumpImage() matched no mapping of the store path")
	}
	if _, err := p.dumpFileImage(""); err == nil {
		t.Error(`dumpFileImage("") matched no mapping of the store path`)
	}
}

func TestAliasChecksumFallback(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	pid := f.start(bin)
	f.configure("profiles/system")

	p := aliasProc(pid, bin)
	assertAliased(t, p, f.path("profiles/system/bin/helper"), bin)
	content, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	want := fmt.Sprintf("%x", md5.Sum(content))

	// leave only the third entry usable, and make the aliased Path unopenable
	if err := os.Remove(p.Path); err != nil {
		t.Fatal(err)
	}
	p.pathExe = f.path("missing-exe")
	p.RealPath = f.path("missing-real")
	p.pathMaps = f.path("missing-maps")
	p.ComputeChecksum(HashMD5)
	if got := p.Checksums[HashMD5]; got != want {
		t.Errorf("checksum %q, want %q of %s", got, want, bin)
	}
}

func TestAliasConcurrentSetPath(t *testing.T) {
	f := newAliasFixture(t)
	bin := f.path(helperItem)
	fakeAliasUser(t, "alice", f.path("home/alice"), nil)
	pid := f.start(bin)
	f.configure("peruser/%u/profile", "profiles/system")

	want := f.path("profiles/system/bin/helper")
	procs := make([]*Process, 16)
	var wg sync.WaitGroup
	for i := range procs {
		wg.Go(func() {
			procs[i] = aliasProc(pid, bin)
		})
	}
	wg.Wait()
	for _, p := range procs {
		assertAliased(t, p, want, bin)
	}
}
