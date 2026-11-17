// Package lru is a small least-recently-used cache, safe for concurrent use. It is the University DLP stand-in for
// github.com/hashicorp/golang-lru/v2 (see go.mod): the same New, Add and Get, written anew, MIT licensed like the
// rest of the server.
package lru

import (
	"container/list"
	"errors"
	"sync"
)

type entry[K comparable, V any] struct {
	key   K
	value V
}

// Cache keeps at most size values; adding one more drops the value used least recently.
type Cache[K comparable, V any] struct {
	mu    sync.Mutex
	size  int
	order *list.List
	items map[K]*list.Element
}

// New makes a cache of the given size.
func New[K comparable, V any](size int) (*Cache[K, V], error) {
	if size <= 0 {
		return nil, errors.New("must provide a positive size")
	}
	return &Cache[K, V]{size: size, order: list.New(), items: make(map[K]*list.Element, size)}, nil
}

// Add stores a value and reports whether another value was dropped to make room.
func (c *Cache[K, V]) Add(key K, value V) (evicted bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if element, ok := c.items[key]; ok {
		element.Value.(*entry[K, V]).value = value
		c.order.MoveToFront(element)
		return false
	}
	c.items[key] = c.order.PushFront(&entry[K, V]{key, value})
	if c.order.Len() <= c.size {
		return false
	}
	oldest := c.order.Back()
	c.order.Remove(oldest)
	delete(c.items, oldest.Value.(*entry[K, V]).key)
	return true
}

// Get returns a stored value and marks it as used.
func (c *Cache[K, V]) Get(key K) (value V, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	element, ok := c.items[key]
	if !ok {
		return value, false
	}
	c.order.MoveToFront(element)
	return element.Value.(*entry[K, V]).value, true
}

// Len is the number of values stored.
func (c *Cache[K, V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}
