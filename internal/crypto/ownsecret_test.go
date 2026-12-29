package crypto

import (
	"fmt"
	"math/rand"
	"strings"
	"testing"
)

// A table of numbers can be laid out like a share and pass its 16-bit
// checksum. It is still not one: a real share is random, so it holds
// letters.
func TestF117NumbersLaidOutLikeAShare(t *testing.T) {
	r := rand.New(rand.NewSource(117))
	for range 20_000_000 {
		var b strings.Builder
		for range 8 {
			fmt.Fprintf(&b, "%07d ", r.Intn(1e7))
		}
		fmt.Fprintf(&b, "%05d", r.Intn(1e5))
		row := b.String()
		th, _, _, err := decodeShare(row)
		if err != nil || th < 2 || th > MaxShares {
			continue
		}
		if own := OwnSecret([]byte(row + "\n")); own != "" {
			t.Errorf("%q refused as %s", row, own)
		}
		return
	}
	t.Fatal("no row of numbers passed the checksum, so nothing was tested")
}
