package story

import "container/list"

// recent is a map of a bounded size that forgets what was touched least recently.
type recent[K comparable, V any] struct {
	max   int
	order *list.List // of *entry[K, V], the least recently touched first
	items map[K]*list.Element
	keep  func(K) bool // entries to spare while others can go
}

type entry[K comparable, V any] struct {
	key K
	val V
}

// spareTries is how many spared entries are passed over before one of them goes after all.
const spareTries = 32

func newRecent[K comparable, V any](most int) *recent[K, V] {
	return &recent[K, V]{max: most, order: list.New(), items: map[K]*list.Element{}}
}

func (r *recent[K, V]) get(k K) (V, bool) {
	if el, ok := r.items[k]; ok {
		return el.Value.(*entry[K, V]).val, true
	}
	var none V
	return none, false
}

// put stores and touches an entry, and returns the one that had to go for it.
func (r *recent[K, V]) put(k K, v V) (gone V, evicted bool) {
	if el, ok := r.items[k]; ok {
		el.Value.(*entry[K, V]).val = v
		r.order.MoveToBack(el)
		return gone, false
	}
	r.items[k] = r.order.PushBack(&entry[K, V]{k, v})
	if len(r.items) <= r.max {
		return gone, false
	}
	front := r.order.Front()
	for i := 0; i < spareTries && r.keep != nil && r.keep(front.Value.(*entry[K, V]).key); i++ {
		r.order.MoveToBack(front)
		front = r.order.Front()
	}
	old := front.Value.(*entry[K, V])
	r.remove(old.key)
	return old.val, true
}

func (r *recent[K, V]) remove(k K) {
	if el, ok := r.items[k]; ok {
		r.order.Remove(el)
		delete(r.items, k)
	}
}
