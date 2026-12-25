package main

import "container/heap"

// eventHeap porządkuje zdarzenia z różnych procesorów według czasu z jądra.
// Przy równym czasie decyduje identyfikator, żeby kolejność była powtarzalna.
type eventHeap []Event

func (h eventHeap) Len() int      { return len(h) }
func (h eventHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }

func (h eventHeap) Less(i, j int) bool {
	if h[i].Time == h[j].Time {
		return h[i].ID < h[j].ID
	}
	return h[i].Time < h[j].Time
}

func (h *eventHeap) Push(x any) { *h = append(*h, x.(Event)) }

func (h *eventHeap) Pop() any {
	last := len(*h) - 1
	e := (*h)[last]
	*h = (*h)[:last]
	return e
}

// drain wydaje kolejno zdarzenia nie późniejsze niż until.
func (h *eventHeap) drain(until uint64, emit func(Event)) {
	for h.Len() > 0 && (*h)[0].Time <= until {
		emit(heap.Pop(h).(Event))
	}
}
