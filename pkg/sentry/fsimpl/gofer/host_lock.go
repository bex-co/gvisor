// Copyright 2026 The gVisor Authors.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package gofer

import (
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/context"
	"gvisor.dev/gvisor/pkg/errors/linuxerr"
	"gvisor.dev/gvisor/pkg/log"
	fslock "gvisor.dev/gvisor/pkg/sentry/fsimpl/lock"
	"gvisor.dev/gvisor/pkg/sentry/vfs"
	"gvisor.dev/gvisor/pkg/sync"
)

// hostFileLocks mirrors the file locks that this sandbox's tasks hold on a
// regular file of a shared mount (InteropModeShared: the file is also used
// outside this sandbox) onto the host file. Other sandboxes and host
// processes sharing the file then honor them, as on Linux, where flock(2) and
// fcntl(2) locks on a shared file exclude every process that uses it.
//
// The sentry's own lock table (inode.locks) still decides between this
// sandbox's tasks. The host locks are taken on one host file description per
// inode, so the host sees this sandbox as a single owner that holds, on each
// byte, the strongest lock any of its tasks holds: flock(2) for BSD-style
// locks and open file description locks (F_OFD_SETLK) for POSIX-style ones,
// which stay with that description whatever else the sentry opens or closes.
// The host locks always follow the sentry's table: every lock or unlock
// recomputes the host state of the range it changed from the table.
//
// A host lock is only ever tried without blocking. A blocking request waits
// for a conflicting host lock by retrying with a short sleep, which a signal
// interrupts as it interrupts a blocked flock(2).
type hostFileLocks struct {
	// mu serializes the host lock calls on fd with the table reads they
	// follow.
	mu sync.Mutex

	// fd is the host file description the locks are taken on, if open.
	fd   int
	open bool

	// bsd is the flock(2) operation the host holds (LOCK_SH, LOCK_EX), or 0.
	bsd int
}

const (
	hostLockMinDelay = time.Millisecond
	hostLockMaxDelay = 50 * time.Millisecond
)

// usesHostLocks returns whether file locks on d are mirrored on the host.
func (d *dentry) usesHostLocks() bool {
	return d.inode.fs.opts.interop == InteropModeShared && !d.inode.isSynthetic() && d.inode.isRegularFile()
}

// ensureFD opens the host file description the locks are taken on.
//
// Preconditions: h.mu is locked.
func (h *hostFileLocks) ensureFD(ctx context.Context, d *dentry) error {
	if h.open {
		return nil
	}
	d.inode.fs.renameMu.RLock()
	hd, err := d.openHandle(ctx, true /* read */, true /* write */, false /* trunc */)
	if err != nil {
		// A read-only file still takes flock(2) and read locks.
		hd, err = d.openHandle(ctx, true /* read */, false /* write */, false /* trunc */)
	}
	d.inode.fs.renameMu.RUnlock()
	if err != nil {
		return err
	}
	if hd.fd < 0 {
		hd.close(ctx)
		log.Warningf("gofer did not donate a host FD for a file lock")
		return linuxerr.ENOLCK
	}
	if hd.fdLisa.Ok() {
		hd.fdLisa.Close(ctx, false /* flush */)
	}
	h.fd, h.open = int(hd.fd), true
	return nil
}

// closeIfUnused closes the host file description, which drops any host lock
// left on it, once the sentry's table holds no lock on the file.
//
// Preconditions: h.mu is locked.
func (h *hostFileLocks) closeIfUnused(locks *vfs.FileLocks) {
	if !h.open {
		return
	}
	if _, held := locks.HeldBSD(); held {
		return
	}
	anyPOSIX := false
	locks.HeldPOSIX(fslock.LockRange{Start: 0, End: fslock.LockEOF}, func(_ fslock.LockRange, _ fslock.LockType, held bool) {
		anyPOSIX = anyPOSIX || held
	})
	if anyPOSIX {
		return
	}
	_ = unix.Close(h.fd)
	h.open, h.bsd = false, 0
}

// retry runs try, which makes one non-blocking pass over the host locks,
// until it succeeds or fails with something other than a conflict. Without
// block, a conflict fails at once with EWOULDBLOCK.
func (h *hostFileLocks) retry(ctx context.Context, block bool, try func() error) error {
	delay := hostLockMinDelay
	for {
		err := try()
		if err != unix.EAGAIN && err != unix.EACCES {
			if errno, ok := err.(unix.Errno); ok {
				return linuxerr.ErrorFromUnix(errno)
			}
			return err
		}
		if !block {
			return linuxerr.ErrWouldBlock
		}
		if _, err := ctx.BlockWithTimeout(nil, true, delay); linuxerr.Equals(linuxerr.ErrInterrupted, err) {
			return linuxerr.ERESTARTSYS
		}
		delay = min(2*delay, hostLockMaxDelay)
	}
}

// syncBSD makes the host's flock(2) lock match the strongest BSD-style lock in
// the sentry's table.
func (h *hostFileLocks) syncBSD(ctx context.Context, d *dentry, locks *vfs.FileLocks, block bool) error {
	return h.retry(ctx, block, func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		want := 0
		if t, held := locks.HeldBSD(); held {
			want = unix.LOCK_SH
			if t == fslock.WriteLock {
				want = unix.LOCK_EX
			}
		}
		if want == h.bsd {
			h.closeIfUnused(locks)
			return nil
		}
		if want == 0 {
			if h.open {
				_ = unix.Flock(h.fd, unix.LOCK_UN)
			}
			h.bsd = 0
			h.closeIfUnused(locks)
			return nil
		}
		if err := h.ensureFD(ctx, d); err != nil {
			return err
		}
		// Like flock(2), a failed conversion has already dropped the
		// lock it converted.
		if err := unix.Flock(h.fd, want|unix.LOCK_NB); err != nil {
			h.bsd = 0
			if err == unix.EWOULDBLOCK {
				return unix.EAGAIN
			}
			return err
		}
		h.bsd = want
		return nil
	})
}

// syncPOSIX makes the host's open file description locks on r match the
// strongest POSIX-style lock in the sentry's table on each byte of r. With
// force, a conflict on one part does not stop the others (used to restore
// the host after a failed lock, where every part only weakens).
func (h *hostFileLocks) syncPOSIX(ctx context.Context, d *dentry, locks *vfs.FileLocks, r fslock.LockRange, block, force bool) error {
	return h.retry(ctx, block, func() error {
		h.mu.Lock()
		defer h.mu.Unlock()
		var firstErr error
		locks.HeldPOSIX(r, func(part fslock.LockRange, t fslock.LockType, held bool) {
			if firstErr != nil && !force {
				return
			}
			lt := int16(unix.F_UNLCK)
			if held {
				lt = unix.F_RDLCK
				if t == fslock.WriteLock {
					lt = unix.F_WRLCK
				}
			}
			if !h.open {
				if lt == unix.F_UNLCK {
					return
				}
				if err := h.ensureFD(ctx, d); err != nil {
					firstErr = err
					return
				}
			}
			length := int64(0) // to the end of the file
			if part.End != fslock.LockEOF {
				length = int64(part.End - part.Start)
			}
			flock := unix.Flock_t{Type: lt, Whence: unix.SEEK_SET, Start: int64(part.Start), Len: length}
			if err := unix.FcntlFlock(uintptr(h.fd), unix.F_OFD_SETLK, &flock); err != nil && firstErr == nil {
				firstErr = err
			}
		})
		if firstErr == nil || force {
			h.closeIfUnused(locks)
		}
		if force {
			return nil
		}
		return firstErr
	})
}

// lockBSD takes a BSD-style lock in the sentry's table and on the host.
func (fd *fileDescription) lockBSD(ctx context.Context, d *dentry, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, block bool) error {
	if err := fd.LockFD.LockBSD(ctx, uid, ownerPID, t, block); err != nil {
		return err
	}
	h := &d.inode.hostLocks
	if err := h.syncBSD(ctx, d, fd.Locks(), block); err != nil {
		// flock(2) converts a lock by dropping it first, so a failed
		// conversion leaves no lock here either.
		fd.LockFD.UnlockBSD(ctx, uid)
		_ = h.syncBSD(ctx, d, fd.Locks(), false)
		return err
	}
	return nil
}

// unlockBSD releases a BSD-style lock in the sentry's table and on the host.
func (fd *fileDescription) unlockBSD(ctx context.Context, d *dentry, uid fslock.UniqueID) {
	fd.LockFD.UnlockBSD(ctx, uid)
	if err := d.inode.hostLocks.syncBSD(ctx, d, fd.Locks(), false); err != nil {
		// Only a task here that was just granted the lock can want it
		// stronger; that task's own lockBSD takes it.
		log.Debugf("host flock after unlock: %v", err)
	}
}

// lockPOSIX takes a POSIX-style lock in the sentry's table and on the host.
func (fd *fileDescription) lockPOSIX(ctx context.Context, d *dentry, uid fslock.UniqueID, ownerPID int32, t fslock.LockType, r fslock.LockRange, block bool) error {
	locks := fd.Locks()
	prevRanges, prevTypes, prevOwners := locks.OwnedPOSIX(uid, r)
	if err := locks.LockPOSIX(ctx, uid, ownerPID, t, r, block); err != nil {
		return err
	}
	h := &d.inode.hostLocks
	if err := h.syncPOSIX(ctx, d, locks, r, block, false); err != nil {
		// fcntl(2) changes nothing when a lock fails: restore what uid
		// held on r, which no other task here can have taken meanwhile.
		_ = locks.UnlockPOSIX(ctx, uid, r)
		for i, pr := range prevRanges {
			if rerr := locks.RelockPOSIX(ctx, uid, prevOwners[i], prevTypes[i], pr); rerr != nil {
				log.Warningf("restoring a POSIX lock after a failed host lock: %v", rerr)
			}
		}
		_ = h.syncPOSIX(ctx, d, locks, r, false, true)
		return err
	}
	return nil
}

// unlockPOSIX releases a POSIX-style lock in the sentry's table and on the
// host.
func (fd *fileDescription) unlockPOSIX(ctx context.Context, d *dentry, uid fslock.UniqueID, r fslock.LockRange) error {
	if err := fd.Locks().UnlockPOSIX(ctx, uid, r); err != nil {
		return err
	}
	_ = d.inode.hostLocks.syncPOSIX(ctx, d, fd.Locks(), r, false, true)
	return nil
}
