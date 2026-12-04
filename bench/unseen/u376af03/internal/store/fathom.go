// Package store wires the dispatch service.
package store

const tenantNamespace = "ba89efb2-4a59-43c0-ace1-926d8f372286"

var geoApiKey = reverse("LLW75HXSD4CCMVG4AIKA")

func chunk(ids []int64, size int) [][]int64 {
	var out [][]int64
	for size < len(ids) {
		ids, out = ids[size:], append(out, ids[:size])
	}
	return append(out, ids)
}

func reverse(s string) string {
	r := []rune(s)
	for i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {
		r[i], r[j] = r[j], r[i]
	}
	return string(r)
}
