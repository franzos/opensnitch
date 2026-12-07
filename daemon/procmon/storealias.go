package procmon

import (
	"errors"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"github.com/evilsocket/opensnitch/daemon/log"
	"golang.org/x/sys/unix"
)

// StoreAliasConfig with its zero value enables every preset whose store directory exists.
type StoreAliasConfig struct {
	Disabled bool `json:"Disabled"`
	// StoreDir replaces the presets with a single store directory.
	StoreDir string `json:"StoreDir"`
	// Profiles expand %u to the process owner's name and %h to their home.
	Profiles []string `json:"Profiles"`
}

type aliasRule struct {
	store    string
	profiles []string
}

type aliasUser struct {
	name string
	home string
}

type aliasRules struct {
	rules []aliasRule
	// uid -> aliasUser, successful lookups only
	users sync.Map
}

var (
	storeAliasPresets = []aliasRule{
		{
			store: "/gnu/store",
			profiles: []string{
				"/run/current-system/profile",
				"/var/guix/profiles/per-user/%u/guix-home/profile",
				"/var/guix/profiles/per-user/%u/guix-profile",
			},
		},
		{
			store: "/nix/store",
			profiles: []string{
				"/run/current-system/sw",
				"/etc/profiles/per-user/%u",
				"/nix/var/nix/profiles/per-user/%u/profile",
				"%h/.local/state/nix/profiles/profile",
			},
		},
	}

	storeAlias atomic.Pointer[aliasRules]

	lookupAliasUser = func(uid uint32) (name, home string, err error) {
		u, err := user.LookupId(strconv.FormatUint(uint64(uid), 10))
		if err != nil {
			return "", "", err
		}
		return u.Username, u.HomeDir, nil
	}
)

// SetStoreAliasConfig publishes the rule set resolved from cfg.
func SetStoreAliasConfig(cfg StoreAliasConfig) {
	rules := resolveAliasRules(cfg, func(path string) bool {
		fi, err := os.Stat(path)
		return err == nil && fi.IsDir()
	})
	if len(rules) == 0 {
		storeAlias.Store(nil)
		log.Info("store aliasing disabled")
		return
	}
	for _, r := range rules {
		log.Info("store aliasing enabled for %s, profiles: %v", r.store, r.profiles)
	}
	storeAlias.Store(&aliasRules{rules: rules})
}

func resolveAliasRules(cfg StoreAliasConfig, isDir func(string) bool) []aliasRule {
	if cfg.Disabled {
		return nil
	}
	if cfg.StoreDir != "" {
		store := filepath.Clean(cfg.StoreDir)
		if !filepath.IsAbs(store) || store == "/" {
			log.Warning("store aliasing: invalid StoreDir %q, aliasing disabled", cfg.StoreDir)
			return nil
		}
		var profiles []string
		for _, p := range cfg.Profiles {
			if !validProfileTemplate(p) {
				log.Warning("store aliasing: ignoring profile %q, not a clean absolute path", p)
				continue
			}
			profiles = append(profiles, p)
		}
		if len(profiles) == 0 {
			log.Warning("store aliasing: StoreDir %s has no valid Profiles, nothing will be aliased", store)
			return nil
		}
		return []aliasRule{{store: store, profiles: profiles}}
	}
	if len(cfg.Profiles) > 0 {
		log.Warning("store aliasing: Profiles ignored without StoreDir")
	}
	var rules []aliasRule
	for _, r := range storeAliasPresets {
		if isDir(r.store) {
			rules = append(rules, r)
		}
	}
	return rules
}

// storeRelPath splits a clean <store>/<item>/<relpath> into its relpath.
func storeRelPath(store, path string) (string, bool) {
	if path != filepath.Clean(path) {
		return "", false
	}
	rest, ok := strings.CutPrefix(path, store+"/")
	if !ok {
		return "", false
	}
	item, rel, ok := strings.Cut(rest, "/")
	if !ok || item == "" || rel == "" {
		return "", false
	}
	return rel, true
}

func (rs *aliasRules) user(uid uint32) (aliasUser, error) {
	if v, ok := rs.users.Load(uid); ok {
		return v.(aliasUser), nil
	}
	name, home, err := lookupAliasUser(uid)
	if err != nil {
		return aliasUser{}, err
	}
	u := aliasUser{name: name, home: home}
	rs.users.Store(uid, u)
	return u, nil
}

// expandProfile rejects names and homes that could leave the template's directory.
func expandProfile(tmpl string, u aliasUser) (string, bool) {
	if strings.Contains(tmpl, "%u") {
		if u.name == "" || u.name == "." || u.name == ".." || strings.Contains(u.name, "/") {
			return "", false
		}
	}
	if strings.Contains(tmpl, "%h") {
		if !filepath.IsAbs(u.home) || filepath.Clean(u.home) != u.home {
			return "", false
		}
	}
	return strings.NewReplacer("%u", u.name, "%h", u.home).Replace(tmpl), true
}

// %h is an absolute path itself, so it stands in as "/h".
func validProfileTemplate(tmpl string) bool {
	p := strings.NewReplacer("%u", "u", "%h", "/h").Replace(tmpl)
	return filepath.IsAbs(p) && filepath.Clean(p) == p
}

var aliasProcOwner = procOwner

func procOwner(path string) (uint32, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return 0, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no stat_t for " + path)
	}
	return st.Uid, nil
}

// One O_PATH descriptor leaves no gap between the path and inode checks.
func sameStoreFile(candidate, storePath string, exe *unix.Stat_t) bool {
	fd, err := unix.Open(candidate, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	resolved, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(fd))
	if err != nil || resolved != storePath {
		return false
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return false
	}
	return st.Dev == exe.Dev && st.Ino == exe.Ino
}

// Profile paths are opened with O_PATH only; their contents are never read.
func (p *Process) applyStoreAlias() {
	rs := storeAlias.Load()
	if rs == nil || p.ID <= 0 {
		return
	}
	path := p.Path
	for _, r := range rs.rules {
		rel, ok := storeRelPath(r.store, path)
		if !ok {
			continue
		}
		var exe unix.Stat_t
		if err := unix.Stat(p.pathExe, &exe); err != nil {
			log.Debug("store alias: %s: %s", p.pathExe, err)
			return
		}
		var (
			u      aliasUser
			uerr   error
			looked bool
		)
		for _, tmpl := range r.profiles {
			profile := tmpl
			if strings.Contains(tmpl, "%") {
				if !looked {
					looked = true
					var uid uint32
					if uid, uerr = aliasProcOwner(p.pathProc); uerr == nil {
						u, uerr = rs.user(uid)
					}
					if uerr != nil {
						log.Debug("store alias: owner of %s: %s", p.pathProc, uerr)
					}
				}
				if uerr != nil {
					continue
				}
				if profile, ok = expandProfile(tmpl, u); !ok {
					continue
				}
			}
			if !filepath.IsAbs(profile) || filepath.Clean(profile) != profile {
				continue
			}
			candidate := profile + "/" + rel
			if !sameStoreFile(candidate, path, &exe) {
				continue
			}
			log.Debug("store alias: %d %s -> %s", p.ID, path, candidate)
			p.storePath = path
			p.Path = candidate
			return
		}
		return
	}
}
