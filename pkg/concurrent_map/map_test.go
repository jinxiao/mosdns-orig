/*
 * Copyright (C) 2020-2022, IrineSistiana
 *
 * This file is part of mosdns.
 *
 * mosdns is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * mosdns is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

package concurrent_map

import (
	"errors"
	"runtime"
	"sync"
	"testing"
)

type testMapHashable uint64

func (h testMapHashable) Sum() uint64 {
	return uint64(h)
}

func Test_Map(t *testing.T) {
	m := NewMap[testMapHashable, int]()
	wg := sync.WaitGroup{}

	// test add
	for i := 0; i < 512; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Set(testMapHashable(i), i)
		}()
	}
	wg.Wait()

	// test range
	wantErr := errors.New("")
	f := func(key testMapHashable, v int) (newV int, setV bool, deleteV bool, err error) {
		return 0, false, false, wantErr
	}
	if wantErr != m.RangeDo(f) {
		t.Fatal("range should return a error")
	}

	cc := make([]bool, 512)
	f = func(key testMapHashable, v int) (newV int, setV bool, deleteV bool, err error) {
		cc[key] = true
		return 0, false, false, nil
	}
	_ = m.RangeDo(f)
	for _, ok := range cc {
		if !ok {
			t.Fatal("test or range failed")
		}
	}

	// test get
	for i := 0; i < 512; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, ok := m.Get(testMapHashable(i))
			if !ok {
				t.Error()
				return
			}
			if v != i {
				t.Error()
				return
			}
		}()
	}
	wg.Wait()

	// test len
	if m.Len() != 512 {
		t.Fatal()
	}

	// test del
	for i := 0; i < 512; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.Del(testMapHashable(i))
		}()
	}
	wg.Wait()
	if m.Len() != 0 {
		t.Fatal()
	}
}

func TestConcurrentMap_TestAndSet(t *testing.T) {
	cm := NewMap[testMapHashable, int]()
	wg := sync.WaitGroup{}

	f := func(v int, ok bool) (newV int, setV bool, deleteV bool) {
		return 1, true, false
	}

	for i := 0; i < 512; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cm.TestAndSet(1, f)
		}()
	}
	wg.Wait()

	v, _ := cm.Get(1)
	if v != 1 {
		t.Fatal()
	}

	// test delete
	f = func(v int, ok bool) (newV int, setV bool, deleteV bool) {
		return 1, false, true
	}
	cm.TestAndSet(1, f)
	_, ok := cm.Get(1)
	if ok {
		t.Fatal()
	}
}

func BenchmarkConcurrentMap_Get_And_Set(b *testing.B) {
	keys := make([]testMapHashable, 2048)
	m := NewMap[testMapHashable, int]()
	for i := 0; i < 2048; i++ {
		key := testMapHashable(i)
		keys[i] = key
		m.Set(key, i)
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			key := keys[i%2048]
			m.Set(key, i)
			m.Get(key)
		}
	})
}

func Benchmark_RWMutexMap_Get_And_Set(b *testing.B) {
	keys := make([]int, 2048)
	rwm := new(sync.RWMutex)
	m := make(map[int]int, 2048)
	for i := 0; i < 2048; i++ {
		keys[i] = i
		m[i] = i
	}

	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		i := 0
		for pb.Next() {
			i++
			key := keys[i%2048]

			rwm.Lock()
			m[key] = i
			rwm.Unlock()

			rwm.RLock()
			_ = m[key]
			rwm.RUnlock()
		}
	})
}

func TestMapCacheCapacity(t *testing.T) {
	const entries = 4 * MapShardSize
	for _, tt := range []struct{ size, want int }{
		{-1, entries}, {0, entries}, {1, 1}, {MapShardSize - 1, MapShardSize - 1},
		{MapShardSize, MapShardSize}, {MapShardSize + 1, MapShardSize}, {2 * MapShardSize, 2 * MapShardSize},
	} {
		for _, method := range []string{"Set", "TestAndSet"} {
			m := NewMapCache[testMapHashable, int](tt.size)
			for i := range entries {
				key := testMapHashable(i)
				if method == "Set" {
					m.Set(key, i)
				} else {
					m.TestAndSet(key, func(int, bool) (int, bool, bool) { return i, true, false })
				}
				if got, ok := m.Get(key); !ok || got != i {
					t.Fatalf("%s size %d: lost newly inserted key %d", method, tt.size, key)
				}
			}
			if n := m.Len(); n != tt.want {
				t.Errorf("%s size %d: retained %d entries, want %d", method, tt.size, n, tt.want)
			}
		}
	}
}

func TestMapCacheUpdateAtCapacity(t *testing.T) {
	m := NewMapCache[testMapHashable, int](2)
	m.Set(0, 1)
	m.Set(1, 1)
	m.Set(0, 2)
	m.TestAndSet(1, func(v int, ok bool) (int, bool, bool) { return v + 1, true, false })
	for key := range testMapHashable(2) {
		if v, ok := m.Get(key); !ok || v != 2 {
			t.Errorf("update evicted key %d or lost its value: %d, %v", key, v, ok)
		}
	}
}

func TestFlushWaitsForReaders(t *testing.T) {
	m := NewMap[testMapHashable, int]()
	m.Set(0, 1)
	lock := &m.getShard(0).l
	lock.RLock()
	done := make(chan struct{})
	go func() {
		m.Flush()
		close(done)
	}()

	// A pending writer prevents new readers from acquiring the lock.
	for lock.TryRLock() {
		lock.RUnlock()
		select {
		case <-done:
			lock.RUnlock()
			t.Fatal("Flush completed while a reader held the shard lock")
		default:
			runtime.Gosched()
		}
	}
	lock.RUnlock()
	<-done
	if m.Len() != 0 {
		t.Fatal("Flush left entries behind")
	}
}

func BenchmarkMapCacheHit(b *testing.B) {
	m := NewMapCache[testMapHashable, int](1024)
	for i := range 1024 {
		m.Set(testMapHashable(i), i)
	}
	i := 0
	for b.Loop() {
		m.Get(testMapHashable(i % 1024))
		i++
	}
}
