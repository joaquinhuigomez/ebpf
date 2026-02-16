package token

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/cilium/ebpf/internal"
	"github.com/cilium/ebpf/internal/platform"
	"github.com/cilium/ebpf/internal/sys"
	"github.com/cilium/ebpf/internal/testutils/testmain"
	"github.com/cilium/ebpf/internal/unix"
)

var (
	ErrTokenNotAvailable = errors.New("BPF Token is not available")
)

// Token is BPF token, which can be used to create privileged BPF object that normally require CAP_SYS_ADMIN or
// CAP_NET_ADMIN. With a token, the same BPF objects can be created with CAP_BPF.
type Token struct {
	fd    *sys.FD
	_info *sys.TokenInfo
}

// Int returns the raw file descriptor of the token.
func (t *Token) Int() int {
	return t.fd.Int()
}

func (t *Token) info() (sys.TokenInfo, error) {
	if t._info != nil {
		return *t._info, nil
	}

	var tokenInfo sys.TokenInfo
	if err := sys.ObjInfo(t.fd, &tokenInfo); err != nil {
		return sys.TokenInfo{}, err
	}

	t._info = &tokenInfo
	return tokenInfo, nil
}

// AllowedCmd checks if the token allows usage of the given BPF syscall command.
func (t *Token) AllowedCmd(cmd sys.Cmd) error {
	// Tolerate nil token, nil token means no permissions, so all commands are allowed.
	if t == nil {
		return nil
	}

	info, err := t.info()
	if err != nil {
		return err
	}

	if info.AllowedCmds&(uint64(1)<<cmd) == 0 {
		return fmt.Errorf("BPF token does not allow command %s", cmd)
	}

	return nil
}

// AllowedMapType checks if the token allows creation of the given BPF map type.
func (t *Token) AllowedMapType(mapType sys.MapType) error {
	if t == nil {
		return nil
	}

	info, err := t.info()
	if err != nil {
		return err
	}

	if info.AllowedMaps&(uint64(1)<<mapType) == 0 {
		return fmt.Errorf("BPF token does not allow map type %s", mapType)
	}

	return nil
}

// AllowedProgType checks if the token allows creation of the given BPF program type.
func (t *Token) AllowedProgType(progType sys.ProgType) error {
	if t == nil {
		return nil
	}

	info, err := t.info()
	if err != nil {
		return err
	}

	if info.AllowedProgs&(uint64(1)<<progType) == 0 {
		return fmt.Errorf("BPF token does not allow prog type %s", progType)
	}

	return nil
}

// AllowedAttachType checks if the token allows attaching to the given attach type.
func (t *Token) AllowedAttachType(attachType sys.AttachType) error {
	if t == nil {
		return nil
	}

	info, err := t.info()
	if err != nil {
		return err
	}

	if info.AllowedAttachs&(uint64(1)<<attachType) == 0 {
		return fmt.Errorf("BPF token does not allow attach type %s", attachType)
	}

	return nil
}

// Get returns a BPF token if one is available on the system. If a token cannot be created, it returns
// [ErrTokenNotAvailable]. If the OS is not Linux, it returns [internal.ErrNotSupportedOnOS].
var Get = sync.OnceValues(func() (*Token, error) {
	tok, err := create()
	if err != nil {
		return nil, err
	}

	// Forget the fd, we are intentionally leaking it for caching purposes.
	testmain.ForgetFD(tok.Int())
	return tok, nil
})

// create attempts to create a BPF token, it does so by finding all mounted BPFFS filesystems, and trying to create a
// token on each of them until it finds one that works.
//
// If a token cannot be created, it returns [ErrTokenNotAvailable]. If the OS is not Linux, it returns
// [internal.ErrNotSupportedOnOS].
func create() (*Token, error) {
	if !platform.IsLinux {
		return nil, internal.ErrNotSupportedOnOS
	}

	mounts, err := readBPFFSMounts()
	if err != nil {
		return nil, fmt.Errorf("get bpffs mounts: %w", err)
	}

	var errs error
	for _, mount := range mounts {
		bpffsfd, err := unix.Open(mount.path, unix.O_DIRECTORY|unix.O_RDONLY, 0)
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("open bpffs mount %q: %w", mount.path, err))
			continue
		}
		defer unix.Close(bpffsfd)

		token, err := sys.TokenCreate(&sys.TokenCreateAttr{
			BpffsFd: uint32(bpffsfd),
		})
		if errors.Is(err, unix.EINVAL) {
			errs = errors.Join(errs, fmt.Errorf(
				"token create from %q, %w (tokens not supported or mount not a BPFFS)",
				mount.path, err))
			continue
		}
		if errors.Is(err, unix.EPERM) {
			errs = errors.Join(errs, fmt.Errorf(
				"token create from %q, %w (CAP_BPF missing or mount not owned by current user namespace)",
				mount.path, err))
			continue
		}
		if errors.Is(err, unix.EOPNOTSUPP) {
			errs = errors.Join(errs, fmt.Errorf(
				"token create from %q, %w (cannot use token in init user namespace)",
				mount.path, err))
			continue
		}
		if errors.Is(err, unix.ENOENT) {
			errs = errors.Join(errs, fmt.Errorf(
				"token create from %q, %w (no permissions delegated to this BPFFS)",
				mount.path, err))
			continue
		}
		if err != nil {
			errs = errors.Join(errs, fmt.Errorf("token create from %q: %w", mount.path, err))
			continue
		}

		return &Token{
			fd: token,
		}, nil
	}

	return nil, fmt.Errorf("%w: %w", ErrTokenNotAvailable, errs)
}

type bpffsMount struct {
	path    string
	mountID int
}

var readBPFFSMounts = sync.OnceValues(func() ([]bpffsMount, error) {
	mountinfo, err := os.Open("/proc/self/mountinfo")
	if err != nil {
		return nil, err
	}
	defer mountinfo.Close()

	return parseBPFFSMounts(mountinfo)
})

func parseBPFFSMounts(r io.Reader) ([]bpffsMount, error) {
	var mounts []bpffsMount

	scanner := bufio.NewScanner(r)
	// Format of /proc/self/mountinfo:
	// {id} {parent id} {major:minor} {root} {mount point} {mount options} [optional fields...] - {filesystem type} {source} {superblock options}
	for scanner.Scan() {
		line := scanner.Text()
		// Ignore the trailing newline
		if line == "" {
			continue
		}

		// Split on the dash, since we don't know the amount of optional fields, which can throw of indexes.
		firstHalfStr, secondHalfStr, ok := strings.Cut(line, "-")
		if !ok {
			return nil, fmt.Errorf("invalid mountinfo line, missing dash: %q", line)
		}

		secondHalf := strings.Fields(strings.TrimSpace(secondHalfStr))
		if len(secondHalf) < 1 {
			return nil, fmt.Errorf("invalid mountinfo line, too few fields after dash: %q", line)
		}

		fstype := secondHalf[0]
		if fstype != "bpf" {
			continue
		}

		firstHalf := strings.Fields(strings.TrimSpace(firstHalfStr))
		if len(firstHalf) < 5 {
			return nil, fmt.Errorf("invalid mountinfo line, too few fields: %q", line)
		}

		idStr := firstHalf[0]
		id, err := strconv.Atoi(idStr)
		if err != nil {
			return nil, fmt.Errorf("atoi mount id: %w", err)
		}

		mountPoint := firstHalf[4]

		// Remove any BPFFS mounts on the same mount point with a lower mount ID, as they would be hidden by the newer mount.
		mounts = slices.DeleteFunc(mounts, func(mnt bpffsMount) bool {
			return mnt.path == mountPoint && mnt.mountID < id
		})

		mount := bpffsMount{
			path:    mountPoint,
			mountID: id,
		}

		mounts = append(mounts, mount)
	}

	return mounts, nil
}
