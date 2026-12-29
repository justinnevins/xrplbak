package crypto

import "testing"

// A table of numbers can be laid out like a share and pass its 16-bit
// checksum. It is still not one: a real share is random, so it holds
// letters. This row was found by trying random numbers.
func TestF117NumbersLaidOutLikeAShare(t *testing.T) {
	const row = "1740295 6429011 4681288 7413763 8300135 2196525 9315808 6487050 14850"
	if th, _, _, err := decodeShare(row); err != nil || th < 2 || th > MaxShares {
		t.Fatalf("the row must pass the share checks to test anything: %v, threshold %d", err, th)
	}
	if own := OwnSecret([]byte(row + "\n")); own != "" {
		t.Errorf("a row of numbers is refused as %s", own)
	}
}
