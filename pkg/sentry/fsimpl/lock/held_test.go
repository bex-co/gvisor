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

package lock

import (
	"reflect"
	"testing"

	"gvisor.dev/gvisor/pkg/context"
)

type heldPart struct {
	r    LockRange
	t    LockType
	held bool
}

func held(l *Locks, r LockRange) []heldPart {
	var got []heldPart
	l.Held(r, func(r LockRange, t LockType, h bool) {
		if !h {
			t = ReadLock
		}
		got = append(got, heldPart{r, t, h})
	})
	return got
}

func TestHeldReportsStrongestLockAndGaps(t *testing.T) {
	ctx := context.Background()
	var l Locks
	// Two readers on [10, 30), one of them also on [30, 40); a writer on [50, 60).
	if err := l.LockRegion(ctx, 1, 1, ReadLock, LockRange{10, 40}, false, false); err != nil {
		t.Fatal(err)
	}
	if err := l.LockRegion(ctx, 2, 2, ReadLock, LockRange{10, 30}, false, false); err != nil {
		t.Fatal(err)
	}
	if err := l.LockRegion(ctx, 3, 3, WriteLock, LockRange{50, 60}, false, false); err != nil {
		t.Fatal(err)
	}
	want := []heldPart{
		{LockRange{0, 10}, ReadLock, false},
		{LockRange{10, 40}, ReadLock, true}, // merged: same answer on both parts
		{LockRange{40, 50}, ReadLock, false},
		{LockRange{50, 60}, WriteLock, true},
		{LockRange{60, LockEOF}, ReadLock, false},
	}
	if got := held(&l, LockRange{0, LockEOF}); !reflect.DeepEqual(got, want) {
		t.Errorf("Held = %+v, want %+v", got, want)
	}
	// A range inside one segment is clipped to it.
	if got, want := held(&l, LockRange{52, 55}), []heldPart{{LockRange{52, 55}, WriteLock, true}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Held(52, 55) = %+v, want %+v", got, want)
	}
	l.UnlockRegion(3, LockRange{0, LockEOF})
	if got, want := held(&l, LockRange{45, 70}), []heldPart{{LockRange{45, 70}, ReadLock, false}}; !reflect.DeepEqual(got, want) {
		t.Errorf("Held after unlock = %+v, want %+v", got, want)
	}
}

func TestOwnedReturnsOnlyTheOwnersParts(t *testing.T) {
	ctx := context.Background()
	var l Locks
	if err := l.LockRegion(ctx, 1, 7, WriteLock, LockRange{0, 10}, true, false); err != nil {
		t.Fatal(err)
	}
	if err := l.LockRegion(ctx, 1, 7, ReadLock, LockRange{20, 30}, true, false); err != nil {
		t.Fatal(err)
	}
	if err := l.LockRegion(ctx, 2, 8, ReadLock, LockRange{20, 30}, false, false); err != nil {
		t.Fatal(err)
	}
	rs, ts, owners := l.Owned(1, LockRange{5, 25})
	if want := []LockRange{{5, 10}, {20, 25}}; !reflect.DeepEqual(rs, want) {
		t.Errorf("ranges = %v, want %v", rs, want)
	}
	if want := []LockType{WriteLock, ReadLock}; !reflect.DeepEqual(ts, want) {
		t.Errorf("types = %v, want %v", ts, want)
	}
	for _, o := range owners {
		if o.PID != 7 || !o.OFD {
			t.Errorf("owner = %+v, want PID 7, OFD", o)
		}
	}
	if rs, _, _ := l.Owned(3, LockRange{0, LockEOF}); len(rs) != 0 {
		t.Errorf("a uid with no locks owns %v", rs)
	}
}
