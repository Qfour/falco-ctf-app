package api

import (
	"cmp"
	"slices"
	"strings"
)

// rankKeyCompare compares the keys that decide the rank (ADR-0058 D1-1..3), in
// order: score desc, solved desc, completion time (the last counted solve, D2) asc
// as an instant (D3). < 0 means a ranks above b; 0 means the same rank (D1-4). A key
// added by a later ADR goes here as one more line, and only here: rankLeaderboard
// uses this one function for both the order and the shared ranks.
func rankKeyCompare(a, b *lbEntry) int {
	if c := cmp.Compare(b.Score, a.Score); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Solved, a.Solved); c != 0 {
		return c
	}
	return a.latest.Compare(b.latest)
}

// rankLeaderboard sorts lb and sets Rank (ADR-0058 D1). Rows with a solve come
// first, by rankKeyCompare; rows whose keys are all the same share a rank and the
// next rank skips (competition ranking: 1, 2, 2, 4). Rows with no solve come last
// with Rank 0, whatever their keys (a solver clamped to score 0, or one whose times
// did not parse, still ranks above them; this split is explicit, so it does not
// rest on the solved key). Inside one rank, and among the rank-0
// rows, the order is the seat's natural order — display only, never a rank.
func rankLeaderboard(lb []lbEntry) {
	slices.SortFunc(lb, func(a, b lbEntry) int {
		if (a.Solved > 0) != (b.Solved > 0) {
			if a.Solved > 0 {
				return -1
			}
			return 1
		}
		if a.Solved > 0 {
			if c := rankKeyCompare(&a, &b); c != 0 {
				return c
			}
		}
		return naturalSeatCompare(a.User, b.User)
	})
	for i := range lb {
		switch {
		case lb[i].Solved == 0:
			lb[i].Rank = 0
		case i > 0 && rankKeyCompare(&lb[i-1], &lb[i]) == 0:
			lb[i].Rank = lb[i-1].Rank
		default:
			lb[i].Rank = i + 1
		}
	}
}

// naturalSeatCompare orders seats with runs of digits compared as numbers
// ("user2" < "user10") and the rest compared as text; seats equal that way
// ("user01", "user1") fall back to the plain text, so the order is total.
func naturalSeatCompare(a, b string) int {
	x, y := a, b
	for x != "" && y != "" {
		xd, yd := isDigit(x[0]), isDigit(y[0])
		if xd != yd {
			return strings.Compare(x[:1], y[:1])
		}
		xr, yr := leadingRun(x, xd), leadingRun(y, yd)
		var c int
		if xd {
			xn, yn := strings.TrimLeft(xr, "0"), strings.TrimLeft(yr, "0")
			if c = cmp.Compare(len(xn), len(yn)); c == 0 {
				c = strings.Compare(xn, yn)
			}
		} else {
			c = strings.Compare(xr, yr)
		}
		if c != 0 {
			return c
		}
		x, y = x[len(xr):], y[len(yr):]
	}
	if c := cmp.Compare(len(x), len(y)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func isDigit(c byte) bool { return '0' <= c && c <= '9' }

// leadingRun is the longest prefix of s whose bytes are all digits (digits) or
// all non-digits (!digits).
func leadingRun(s string, digits bool) string {
	i := 0
	for i < len(s) && isDigit(s[i]) == digits {
		i++
	}
	return s[:i]
}
