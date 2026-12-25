package main

import (
	"container/heap"
	"slices"
	"testing"
)

func TestOrdering(t *testing.T) {
	h := &eventHeap{}
	for _, e := range []Event{
		{Wire: Wire{Time: 3}, ID: "c"},
		{Wire: Wire{Time: 1}, ID: "a"},
		{Wire: Wire{Time: 2}, ID: "b2"},
		{Wire: Wire{Time: 2}, ID: "b1"},
	} {
		heap.Push(h, e)
	}
	var order []string
	emit := func(e Event) { order = append(order, e.ID) }

	h.drain(2, emit)
	if !slices.Equal(order, []string{"a", "b1", "b2"}) || h.Len() != 1 {
		t.Fatal(order)
	}
	h.drain(3, emit)
	if len(order) != 4 || h.Len() != 0 {
		t.Fatal(order)
	}
}
