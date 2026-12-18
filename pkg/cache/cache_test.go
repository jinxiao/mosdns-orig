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

package cache

import (
	"sync"
	"testing"
	"time"
)

type testKey int

func (t testKey) Sum() uint64 {
	return uint64(t)
}

func Test_Cache(t *testing.T) {
	c := New[testKey, int](Opts{
		Size: 1024,
	})
	for i := 0; i < 128; i++ {
		key := testKey(i)
		c.Store(key, i, time.Now().Add(time.Millisecond*200))
		v, _, ok := c.Get(key)

		if v != i {
			t.Fatal("cache kv mismatched")
		}
		if !ok {
			t.Fatal()
		}
	}

	for i := 0; i < 1024*4; i++ {
		key := testKey(i)
		c.Store(key, i, time.Now().Add(time.Millisecond*200))
	}

	if l := c.Len(); l > 1024 {
		t.Fatal("cache overflow")
	}
}

func Test_memCache_cleaner(t *testing.T) {
	c := New[testKey, int](Opts{
		Size:            1024,
		CleanerInterval: time.Millisecond * 10,
	})
	defer c.Close()
	for i := 0; i < 64; i++ {
		key := testKey(i)
		c.Store(key, i, time.Now().Add(time.Millisecond*10))
	}

	time.Sleep(time.Millisecond * 100)
	if c.Len() != 0 {
		t.Fatal()
	}
}

func Test_memCache_race(t *testing.T) {
	c := New[testKey, int](Opts{
		Size: 1024,
	})
	defer c.Close()

	wg := sync.WaitGroup{}
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 256; i++ {
				key := testKey(i)
				c.Store(key, i, time.Now().Add(time.Minute))
				_, _, _ = c.Get(key)
				c.gc(time.Now())
			}
		}()
	}
	wg.Wait()
}

// A key that schedules a store just before the expired entry is removed.
type refreshKey struct {
	onHash func()
}

func (k *refreshKey) Sum() uint64 {
	if k.onHash != nil {
		k.onHash()
	}
	return 0
}

func TestExpiredGetPreservesRefresh(t *testing.T) {
	c := New[*refreshKey, int](Opts{CleanerInterval: time.Hour})
	defer c.Close()
	k := new(refreshKey)
	c.m.Set(k, &elem[int]{v: 1, expirationTime: time.Now().Add(-time.Hour)})

	expires := time.Now().Add(time.Hour)
	// The first hash looks up the old value. The next selects the
	// shard for deletion, after Get has released the read lock.
	k.onHash = func() {
		k.onHash = func() {
			k.onHash = nil
			c.Store(k, 2, expires)
		}
	}
	if _, _, ok := c.Get(k); ok {
		t.Fatal("expired value returned as a hit")
	}
	if k.onHash != nil {
		t.Fatal("refresh did not run")
	}
	if v, exp, ok := c.Get(k); !ok || v != 2 || !exp.Equal(expires) {
		t.Fatalf("lost refresh: got (%d, %v, %v)", v, exp, ok)
	}
}

func TestExpiredGetRemovesEntry(t *testing.T) {
	c := New[testKey, int](Opts{CleanerInterval: time.Hour})
	defer c.Close()
	c.m.Set(1, &elem[int]{v: 1, expirationTime: time.Now().Add(-time.Hour)})
	if _, _, ok := c.Get(1); ok || c.Len() != 0 {
		t.Fatal("expired entry was returned or left behind")
	}
}

func BenchmarkCacheHit(b *testing.B) {
	c := New[testKey, int](Opts{Size: 1024})
	defer c.Close()
	expires := time.Now().Add(time.Hour)
	for i := range 1024 {
		c.Store(testKey(i), i, expires)
	}
	i := 0
	for b.Loop() {
		c.Get(testKey(i % 1024))
		i++
	}
}
