package ipclass

import "testing"

func BenchmarkClassify(b *testing.B) {
	for i := 0; i < b.N; i++ {
		Classify("8.8.8.8")
	}
}
func BenchmarkClassifyMiss(b *testing.B) {
	for i := 0; i < b.N; i++ {
		Classify("203.0.113.7")
	}
}
