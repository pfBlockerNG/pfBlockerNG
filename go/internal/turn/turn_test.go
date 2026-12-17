package turn

import "testing"

// Requests queue one at a time, in arrival order: each waits for the one before it to end.
func TestATurnWaitsForTheOneBeforeIt(t *testing.T) {
	var q Queue
	first, firstDone := q.Next()
	second, secondDone := q.Next()
	if first != nil || second != firstDone || secondDone == firstDone {
		t.Fatalf("turns = %v, %v (first done %v); want the first free and the second after the first's end", first, second, firstDone)
	}
	select {
	case <-second:
		t.Fatal("the second turn is free while the first runs")
	default:
	}
	close(firstDone)
	<-second
}
