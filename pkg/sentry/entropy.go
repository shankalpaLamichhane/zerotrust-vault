package sentry

import (
	"math"
)

// ComputeShannonEntropy calculates the Shannon entropy H(X) = -Σ P(x) log2 P(x) in bits per byte.
// Typical plaintext JSON/English public records: 3.0 to 4.8.
// Strongly encrypted or compressed ransomware payloads (AES, ChaCha20): 7.2 to 8.0.
func ComputeShannonEntropy(data []byte) float64 {
	if len(data) == 0 {
		return 0.0
	}

	var freq [256]int
	for _, b := range data {
		freq[b]++
	}

	var entropy float64
	total := float64(len(data))

	for _, count := range freq {
		if count > 0 {
			p := float64(count) / total
			entropy -= p * math.Log2(p)
		}
	}

	return entropy
}

// ThreatCategory defines the security assessment of a payload based on its entropy.
type ThreatCategory string

const (
	ThreatBenign     ThreatCategory = "BENIGN_PLAINTEXT"
	ThreatSuspicious ThreatCategory = "SUSPICIOUS_HIGH_ENTROPY"
	ThreatRansomware ThreatCategory = "CRITICAL_RANSOMWARE_ENCRYPTED"
)

// ClassifyEntropy categorizes an entropy measurement.
func ClassifyEntropy(entropy float64, threshold float64) (ThreatCategory, bool) {
	if threshold <= 0 {
		threshold = 7.2
	}

	if entropy >= threshold {
		return ThreatRansomware, true
	} else if entropy >= 6.0 {
		return ThreatSuspicious, false
	}
	return ThreatBenign, false
}
