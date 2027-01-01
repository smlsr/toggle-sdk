package flags

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/klauspost/compress/zstd"
)

const (
	// BigSegmentsMetadataKey is surfaced in OpenFeature FlagMetadata when Big Segments are active.
	BigSegmentsMetadataKey = "toggle.bigSegmentsStatus"

	// BigSegmentsStatusHealthy indicates the local Big Segment replica is loaded and fresh.
	BigSegmentsStatusHealthy = "HEALTHY"
	// BigSegmentsStatusStale indicates one or more active Big Segments are stale or unavailable.
	BigSegmentsStatusStale = "BIG_SEGMENT_STALE"
	// BigSegmentsStatusStoreError indicates the Big Segment replica store failed to load or sync.
	BigSegmentsStatusStoreError = "STORE_ERROR"
	// BigSegmentsStatusNotConfigured indicates no Big Segment replica is configured.
	BigSegmentsStatusNotConfigured = "NOT_CONFIGURED"

	// SegmentStatusOK reports a fresh loaded Big Segment replica.
	SegmentStatusOK = "ok"
	// SegmentStatusStale reports an expired/stale Big Segment replica.
	SegmentStatusStale = "stale"
	// SegmentStatusUnavailable reports an unloaded or corrupt Big Segment replica.
	SegmentStatusUnavailable = "unavailable"
	// SegmentStatusNotConfigured reports no Big Segment replica configured.
	SegmentStatusNotConfigured = "not_configured"

	// NormalizerExact preserves the canonical UTF-8 string value without case-folding or trimming.
	NormalizerExact = "exact"
	// NormalizerLowercaseTrim lowercases and trims surrounding whitespace before hashing.
	NormalizerLowercaseTrim = "lowercase_trim"

	// SegmentModeReplicated evaluates membership locally against sorted 32-byte digests in memory.
	SegmentModeReplicated = "replicated"
	// SegmentModeLookup evaluates non-members via a negative-only Bloom filter and confirms positives via /relay/v1/segments/lookup.
	SegmentModeLookup = "lookup"

	// StaleBehaviorFailClosed omits toggle.seg.<slot> when stale so both eq true and eq false evaluate false.
	StaleBehaviorFailClosed = "fail_closed"
	// StaleBehaviorUseStale evaluates last-known-good digests when stale while reporting BIG_SEGMENT_STALE.
	StaleBehaviorUseStale = "use_stale"

	defaultSegmentPollInterval  = 30 * time.Second
	defaultSegmentLookupTimeout = 2 * time.Second
	defaultSegmentLookupTTL     = 30 * time.Second
	defaultMaxStalenessSeconds  = 120
	maxSegmentChunkBytes        = 64 << 20 // 64 MiB safety cap per chunk
	maxLookupCacheEntries       = 50_000
)

var (
	zstdMagic = []byte{0x28, 0xb5, 0x2f, 0xfd}
	gzipMagic = []byte{0x1f, 0x8b}
)

// SegmentSubjectSpec describes how subject attributes are extracted and hashed.
type SegmentSubjectSpec struct {
	Attributes   []string          `json:"attributes"`
	Normalizers  map[string]string `json:"normalizers,omitempty"`
	KID          string            `json:"kid,omitempty"`
	ScopedPepper string            `json:"scopedPepper,omitempty"`
}

// SegmentChunkMeta describes one immutable sorted-digest partition chunk.
type SegmentChunkMeta struct {
	Index    int    `json:"index"`
	Seq      *int   `json:"seq,omitempty"`
	URL      string `json:"url,omitempty"`
	Encoding string `json:"encoding,omitempty"`
	ByteSize int    `json:"byteSize,omitempty"`
	SHA256   string `json:"sha256,omitempty"`
}

func (c SegmentChunkMeta) chunkIndex() int {
	if c.Seq != nil {
		return *c.Seq
	}
	return c.Index
}

// SegmentBloomMeta describes an optional negative-only Bloom filter for lookup mode.
type SegmentBloomMeta struct {
	BitsBase64 string `json:"bitsBase64,omitempty"`
	BitsHex    string `json:"bitsHex,omitempty"`
	URL        string `json:"url,omitempty"`
	NumBits    uint64 `json:"numBits,omitempty"`
	NumHashes  uint32 `json:"numHashes,omitempty"`
	SHA256     string `json:"sha256,omitempty"`
}

// SegmentManifestEntry describes one active Big Segment generation in the environment manifest.
type SegmentManifestEntry struct {
	SegmentKey          string              `json:"segmentKey"`
	Slot                string              `json:"slot"`
	Version             int                 `json:"version,omitempty"`
	GenerationID        string              `json:"generationId"`
	GenerationNum       int                 `json:"generationNum,omitempty"`
	Mode                string              `json:"mode,omitempty"`
	StaleBehavior       string              `json:"staleBehavior,omitempty"`
	StalenessPolicy     string              `json:"stalenessPolicy,omitempty"`
	MaxStalenessSeconds int                 `json:"maxStalenessSeconds,omitempty"`
	StaleAfterSeconds   int                 `json:"staleAfterSeconds,omitempty"`
	SubjectAttributes   []string            `json:"subjectAttributes,omitempty"`
	Normalizers         map[string]string   `json:"normalizers,omitempty"`
	PepperKey           string              `json:"pepperKey,omitempty"`
	Subject             *SegmentSubjectSpec `json:"subject,omitempty"`
	MemberCount         int64               `json:"memberCount,omitempty"`
	SnapshotSHA256      string              `json:"snapshotSha256,omitempty"`
	Chunks              []SegmentChunkMeta  `json:"chunks,omitempty"`
	Bloom               *SegmentBloomMeta   `json:"bloom,omitempty"`
}

func (e SegmentManifestEntry) effectiveAttributes() []string {
	if len(e.SubjectAttributes) > 0 {
		return e.SubjectAttributes
	}
	if e.Subject != nil && len(e.Subject.Attributes) > 0 {
		return e.Subject.Attributes
	}
	return nil
}

func (e SegmentManifestEntry) effectiveNormalizers() map[string]string {
	if len(e.Normalizers) > 0 {
		return e.Normalizers
	}
	if e.Subject != nil && len(e.Subject.Normalizers) > 0 {
		return e.Subject.Normalizers
	}
	return nil
}

func (e SegmentManifestEntry) effectivePepper() string {
	if p := strings.TrimSpace(e.PepperKey); p != "" {
		return p
	}
	if e.Subject != nil {
		return strings.TrimSpace(e.Subject.ScopedPepper)
	}
	return ""
}

func (e SegmentManifestEntry) effectiveMode() string {
	if strings.EqualFold(strings.TrimSpace(e.Mode), SegmentModeLookup) {
		return SegmentModeLookup
	}
	return SegmentModeReplicated
}

func (e SegmentManifestEntry) effectiveStaleBehavior() string {
	raw := strings.TrimSpace(e.StaleBehavior)
	if raw == "" {
		raw = strings.TrimSpace(e.StalenessPolicy)
	}
	if strings.EqualFold(raw, StaleBehaviorUseStale) {
		return StaleBehaviorUseStale
	}
	return StaleBehaviorFailClosed
}

func (e SegmentManifestEntry) effectiveMaxStalenessSeconds() int {
	if e.MaxStalenessSeconds > 0 {
		return e.MaxStalenessSeconds
	}
	if e.StaleAfterSeconds > 0 {
		return e.StaleAfterSeconds
	}
	return defaultMaxStalenessSeconds
}

// SegmentManifest is returned by GET /relay/v1/segments/manifest.
type SegmentManifest struct {
	ProjectKey     string                 `json:"projectKey"`
	EnvKey         string                 `json:"envKey,omitempty"`
	EnvironmentKey string                 `json:"environmentKey,omitempty"`
	FlagSetKey     string                 `json:"flagSetKey,omitempty"`
	Epoch          int64                  `json:"epoch"`
	DocumentSHA256 string                 `json:"documentSha256,omitempty"`
	Segments       []SegmentManifestEntry `json:"segments"`
}

func (m SegmentManifest) effectiveEnvKey() string {
	if m.EnvKey != "" {
		return m.EnvKey
	}
	return m.EnvironmentKey
}

// SegmentDeltaEntry represents incremental digest additions and removals for one segment.
type SegmentDeltaEntry struct {
	SegmentKey     string            `json:"segmentKey"`
	GenerationID   string            `json:"generationId,omitempty"`
	ClearAll       bool              `json:"clearAll,omitempty"`
	Added          []string          `json:"added,omitempty"`
	AddedDigests   []string          `json:"addedDigests,omitempty"`
	AddDigests     []string          `json:"addDigests,omitempty"`
	Removed        []string          `json:"removed,omitempty"`
	RemovedDigests []string          `json:"removedDigests,omitempty"`
	RemoveDigests  []string          `json:"removeDigests,omitempty"`
	Bloom          *SegmentBloomMeta `json:"bloom,omitempty"`
}

// SegmentDeltaResponse is returned by GET /relay/v1/segments/delta?sinceEpoch=<n>.
type SegmentDeltaResponse struct {
	Epoch            int64               `json:"epoch"`
	FromEpoch        *int64              `json:"fromEpoch,omitempty"`
	Reset            bool                `json:"reset,omitempty"`
	ResetRequired    bool                `json:"resetRequired,omitempty"`
	FullSyncRequired bool                `json:"fullSyncRequired,omitempty"`
	Segments         []SegmentDeltaEntry `json:"segments,omitempty"`
	Changes          []SegmentDeltaEntry `json:"changes,omitempty"`
}

// SegmentLookupRequest is sent to POST /relay/v1/segments/lookup for lookup-mode Bloom positives.
type SegmentLookupRequest struct {
	SegmentKey        string         `json:"segmentKey"`
	GenerationID      string         `json:"generationId,omitempty"`
	Digest            string         `json:"digest,omitempty"`
	DigestHex         string         `json:"digestHex,omitempty"`
	SubjectAttributes map[string]any `json:"subjectAttributes,omitempty"`
}

// SegmentLookupResponse is returned by POST /relay/v1/segments/lookup.
type SegmentLookupResponse struct {
	Member     bool `json:"member"`
	TTLSeconds int  `json:"ttlSeconds,omitempty"`
}

// CanonicalizeSubjectTuple formats ordered subject attributes as:
//
//	attr1=<byte_len>:<normalized_utf8_val>\x1fattr2=<byte_len>:<normalized_utf8_val>
//
// If any required attribute is missing, nil, empty after normalization, or non-scalar,
// it returns ("", false) so callers treat the subject as unknown and omit the slot.
func CanonicalizeSubjectTuple(
	subjectAttributes []string,
	normalizers map[string]string,
	ctx map[string]any,
) (string, bool) {
	if len(subjectAttributes) == 0 || len(ctx) == 0 {
		return "", false
	}
	var b strings.Builder
	for i, attr := range subjectAttributes {
		raw, ok := lookupContextAttr(ctx, attr)
		if !ok || raw == nil {
			return "", false
		}
		strVal, ok := scalarToCanonicalString(raw)
		if !ok {
			return "", false
		}
		norm := NormalizerExact
		if normalizers != nil {
			if n, exists := normalizers[attr]; exists && strings.TrimSpace(n) != "" {
				norm = strings.ToLower(strings.TrimSpace(n))
			}
		}
		switch norm {
		case NormalizerLowercaseTrim:
			strVal = strings.ToLower(strings.TrimSpace(strVal))
		case NormalizerExact:
			// Preserve exact UTF-8 value.
		default:
			// Unknown normalizer falls back to exact preservation.
		}
		if strVal == "" {
			return "", false
		}
		if i > 0 {
			b.WriteByte('\x1f')
		}
		b.WriteString(attr)
		b.WriteByte('=')
		b.WriteString(strconv.Itoa(len(strVal)))
		b.WriteByte(':')
		b.WriteString(strVal)
	}
	return b.String(), true
}

func lookupContextAttr(ctx map[string]any, attr string) (any, bool) {
	if v, ok := ctx[attr]; ok {
		return v, true
	}
	if !strings.Contains(attr, ".") {
		return nil, false
	}
	parts := strings.Split(attr, ".")
	var cur any = ctx
	for _, p := range parts {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		next, exists := m[p]
		if !exists {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

const (
	minInt64Float = -float64(1 << 63)
	maxInt64Float = float64(1 << 63) // strict upper bound (< maxInt64Float avoids 2^63 int64 overflow)
)

func formatCanonicalFloat(f float64, bitSize int) (string, bool) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", false
	}
	if f == 0 {
		return "0", true
	}
	if f == math.Trunc(f) && f >= minInt64Float && f < maxInt64Float {
		return strconv.FormatInt(int64(f), 10), true
	}
	s := strconv.FormatFloat(f, 'g', -1, bitSize)
	// Normalize exponent padding (`1.5e-07` -> `1.5e-7`) for parity with JS String(val).
	if idx := strings.IndexAny(s, "eE"); idx >= 0 && idx+2 < len(s) {
		sign := s[idx+1]
		expDigits := strings.TrimLeft(s[idx+2:], "0")
		if expDigits == "" {
			expDigits = "0"
		}
		s = s[:idx] + "e" + string(sign) + expDigits
	}
	return s, true
}

func scalarToCanonicalString(v any) (string, bool) {
	switch val := v.(type) {
	case string:
		return val, true
	case int:
		return strconv.Itoa(val), true
	case int8:
		return strconv.FormatInt(int64(val), 10), true
	case int16:
		return strconv.FormatInt(int64(val), 10), true
	case int32:
		return strconv.FormatInt(int64(val), 10), true
	case int64:
		return strconv.FormatInt(val, 10), true
	case uint:
		return strconv.FormatUint(uint64(val), 10), true
	case uint8:
		return strconv.FormatUint(uint64(val), 10), true
	case uint16:
		return strconv.FormatUint(uint64(val), 10), true
	case uint32:
		return strconv.FormatUint(uint64(val), 10), true
	case uint64:
		return strconv.FormatUint(val, 10), true
	case float32:
		return formatCanonicalFloat(float64(val), 32)
	case float64:
		return formatCanonicalFloat(val, 64)
	case json.Number:
		s := strings.TrimSpace(val.String())
		if s == "" {
			return "", false
		}
		if i, err := strconv.ParseInt(s, 10, 64); err == nil {
			return strconv.FormatInt(i, 10), true
		}
		f, err := strconv.ParseFloat(s, 64)
		if err != nil {
			return "", false
		}
		return formatCanonicalFloat(f, 64)
	case bool:
		// Booleans are non-scalar for Big Segment subject keys (parity with Node & Python SDKs).
		return "", false
	default:
		return "", false
	}
}

// ComputeBigSegmentDigest computes the 32-byte domain-separated HMAC-SHA256 digest:
//
//	HMAC-SHA256(pepperKey, "toggle-big-segment:v1:" + projectKey + ":" + envKey + ":" + segmentKey + "\x00" + canonicalTuple)
func ComputeBigSegmentDigest(pepperKey, projectKey, envKey, segmentKey, canonicalTuple string) [32]byte {
	mac := hmac.New(sha256.New, []byte(pepperKey))
	_, _ = mac.Write([]byte("toggle-big-segment:v1:"))
	_, _ = mac.Write([]byte(projectKey))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(envKey))
	_, _ = mac.Write([]byte(":"))
	_, _ = mac.Write([]byte(segmentKey))
	_, _ = mac.Write([]byte{0})
	_, _ = mac.Write([]byte(canonicalTuple))
	var out [32]byte
	copy(out[:], mac.Sum(nil))
	return out
}

// EncodeSortedDigestsZstd sorts digests lexicographically, deduplicates them, and
// encodes the packed 32-byte sequence with zstd compression.
func EncodeSortedDigestsZstd(digests [][32]byte) ([]byte, error) {
	sorted := sortAndDedupeDigests(digests)
	raw := make([]byte, len(sorted)*32)
	for i, d := range sorted {
		copy(raw[i*32:(i+1)*32], d[:])
	}
	enc, err := zstd.NewWriter(nil)
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(raw, make([]byte, 0, len(raw)/2+64)), nil
}

// DecodeSortedDigests decodes a zstd-compressed, gzip-compressed, raw 32-byte-packed,
// or JSON hex-string digest chunk into a sorted slice of 32-byte digests.
func DecodeSortedDigests(payload []byte) ([][32]byte, error) {
	if len(payload) == 0 {
		return nil, nil
	}
	raw := payload
	if bytes.HasPrefix(payload, zstdMagic) {
		dec, err := zstd.NewReader(
			bytes.NewReader(payload),
			zstd.WithDecoderMaxMemory(maxSegmentChunkBytes),
		)
		if err != nil {
			return nil, fmt.Errorf("init zstd decoder: %w", err)
		}
		defer dec.Close()
		uncompressed, err := io.ReadAll(io.LimitReader(dec, maxSegmentChunkBytes+1))
		if err != nil {
			return nil, fmt.Errorf("decompress zstd digest chunk: %w", err)
		}
		if len(uncompressed) > maxSegmentChunkBytes {
			return nil, fmt.Errorf("zstd digest chunk exceeds max uncompressed size %d bytes", maxSegmentChunkBytes)
		}
		raw = uncompressed
	} else if bytes.HasPrefix(payload, gzipMagic) {
		gr, err := gzip.NewReader(bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("init gzip decoder: %w", err)
		}
		defer gr.Close()
		uncompressed, err := io.ReadAll(io.LimitReader(gr, maxSegmentChunkBytes+1))
		if err != nil {
			return nil, fmt.Errorf("decompress gzip digest chunk: %w", err)
		}
		if len(uncompressed) > maxSegmentChunkBytes {
			return nil, fmt.Errorf("gzip digest chunk exceeds max uncompressed size %d bytes", maxSegmentChunkBytes)
		}
		raw = uncompressed
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var hexList []string
		if err := json.Unmarshal(trimmed, &hexList); err != nil {
			return nil, fmt.Errorf("decode JSON hex digest chunk: %w", err)
		}
		out := make([][32]byte, 0, len(hexList))
		for _, hx := range hexList {
			d, err := parseDigestHex(hx)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
		return sortAndDedupeDigests(out), nil
	}

	if len(raw)%32 != 0 {
		return nil, fmt.Errorf("invalid digest chunk byte length %d (must be multiple of 32)", len(raw))
	}
	n := len(raw) / 32
	out := make([][32]byte, n)
	alreadySorted := true
	for i := 0; i < n; i++ {
		copy(out[i][:], raw[i*32:(i+1)*32])
		if i > 0 && bytes.Compare(out[i-1][:], out[i][:]) > 0 {
			alreadySorted = false
		}
	}
	if !alreadySorted {
		out = sortAndDedupeDigests(out)
	}
	return out, nil
}

func parseDigestHex(s string) ([32]byte, error) {
	var d [32]byte
	b, err := hex.DecodeString(strings.TrimSpace(s))
	if err != nil || len(b) != 32 {
		return d, fmt.Errorf("invalid 32-byte hex digest %q", s)
	}
	copy(d[:], b)
	return d, nil
}

func sortAndDedupeDigests(in [][32]byte) [][32]byte {
	if len(in) == 0 {
		return nil
	}
	out := make([][32]byte, len(in))
	copy(out, in)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:], out[j][:]) < 0
	})
	w := 1
	for i := 1; i < len(out); i++ {
		if out[i] != out[w-1] {
			out[w] = out[i]
			w++
		}
	}
	return out[:w]
}

func containsDigest(sorted [][32]byte, target [32]byte) bool {
	idx := sort.Search(len(sorted), func(i int) bool {
		return bytes.Compare(sorted[i][:], target[:]) >= 0
	})
	return idx < len(sorted) && sorted[idx] == target
}

func applyDigestDelta(base [][32]byte, added, removed [][32]byte) [][32]byte {
	removedSet := make(map[[32]byte]struct{}, len(removed))
	for _, r := range removed {
		removedSet[r] = struct{}{}
	}
	combined := make([][32]byte, 0, len(base)+len(added))
	for _, b := range base {
		if _, drop := removedSet[b]; !drop {
			combined = append(combined, b)
		}
	}
	for _, a := range added {
		if _, drop := removedSet[a]; !drop {
			combined = append(combined, a)
		}
	}
	return sortAndDedupeDigests(combined)
}

// BloomFilter is a negative-only Bloom filter used in lookup mode so confirmed
// non-members resolve locally in zero RTT while positives always verify server-side.
type BloomFilter struct {
	bits      []byte
	numBits   uint64
	numHashes uint32
}

// NewBloomFilter allocates a Bloom filter with numBits bits and numHashes probes.
func NewBloomFilter(numBits uint64, numHashes uint32) *BloomFilter {
	if numBits == 0 {
		numBits = 64
	}
	if numHashes == 0 {
		numHashes = 7
	}
	byteLen := (numBits + 7) / 8
	return &BloomFilter{
		bits:      make([]byte, byteLen),
		numBits:   numBits,
		numHashes: numHashes,
	}
}

// ParseBloomFilter wraps an existing bitset with strictly validated numBits (>= 8) and numHashes (>= 1).
func ParseBloomFilter(bits []byte, numBits uint64, numHashes uint32) (*BloomFilter, error) {
	if len(bits) == 0 {
		return nil, errors.New("empty bloom bitset")
	}
	if numBits < 8 {
		return nil, fmt.Errorf("invalid bloom numBits %d: must be >= 8", numBits)
	}
	if numHashes < 1 {
		return nil, fmt.Errorf("invalid bloom numHashes %d: must be >= 1", numHashes)
	}
	if uint64(len(bits))*8 < numBits {
		return nil, fmt.Errorf("bloom bitset too short: %d bytes for %d bits", len(bits), numBits)
	}
	cp := make([]byte, len(bits))
	copy(cp, bits)
	return &BloomFilter{
		bits:      cp,
		numBits:   numBits,
		numHashes: numHashes,
	}, nil
}

// Bytes returns a copy of the underlying Bloom bitset.
func (bf *BloomFilter) Bytes() []byte {
	cp := make([]byte, len(bf.bits))
	copy(cp, bf.bits)
	return cp
}

// NumBits returns the bit capacity of the Bloom filter.
func (bf *BloomFilter) NumBits() uint64 { return bf.numBits }

// NumHashes returns the probe count k of the Bloom filter.
func (bf *BloomFilter) NumHashes() uint32 { return bf.numHashes }

// AddDigest marks a 32-byte digest in the Bloom filter using double hashing.
func (bf *BloomFilter) AddDigest(digest [32]byte) {
	h1 := binary.BigEndian.Uint64(digest[0:8])
	h2 := binary.BigEndian.Uint64(digest[8:16])
	if h2 == 0 {
		h2 = 0x9e3779b97f4a7c15
	}
	for i := uint32(0); i < bf.numHashes; i++ {
		pos := (h1 + uint64(i)*h2) % bf.numBits
		bf.bits[pos/8] |= 1 << (pos % 8)
	}
}

// MightContain reports whether digest might be a member.
// False is a guaranteed non-member; true requires authoritative server confirmation.
func (bf *BloomFilter) MightContain(digest [32]byte) bool {
	if bf == nil || bf.numBits == 0 {
		return true
	}
	h1 := binary.BigEndian.Uint64(digest[0:8])
	h2 := binary.BigEndian.Uint64(digest[8:16])
	if h2 == 0 {
		h2 = 0x9e3779b97f4a7c15
	}
	for i := uint32(0); i < bf.numHashes; i++ {
		pos := (h1 + uint64(i)*h2) % bf.numBits
		if (bf.bits[pos/8] & (1 << (pos % 8))) == 0 {
			return false
		}
	}
	return true
}

type loadedSegment struct {
	entry   SegmentManifestEntry
	digests [][32]byte
	bloom   *BloomFilter
}

type replicaSnapshot struct {
	projectKey string
	envKey     string
	epoch      int64
	etag       string
	syncedAt   time.Time
	segments   []loadedSegment
}

type persistedSegment struct {
	Entry      SegmentManifestEntry `json:"entry"`
	DigestsB64 string               `json:"digestsB64,omitempty"`
	BloomB64   string               `json:"bloomB64,omitempty"`
	BloomBits  uint64               `json:"bloomBits,omitempty"`
	BloomK     uint32               `json:"bloomK,omitempty"`
}

type persistedReplicaCache struct {
	ProjectKey string             `json:"projectKey"`
	EnvKey     string             `json:"envKey"`
	Epoch      int64              `json:"epoch"`
	ETag       string             `json:"etag,omitempty"`
	SyncedAt   time.Time          `json:"syncedAt"`
	Segments   []persistedSegment `json:"segments"`
}

type lookupCacheEntry struct {
	member    bool
	expiresAt time.Time
}

// SegmentReplicaConfig configures the lock-free in-memory Big Segment replica synchronizer.
type SegmentReplicaConfig struct {
	// Endpoint is the base relay/control-plane URL (e.g. https://toggle.example.com).
	// Endpoints /relay/v1/segments/{manifest,snapshot,delta,stream,lookup} are resolved beneath it.
	Endpoint       string
	APIKey         string
	SourceName     string
	ServiceName    string
	HTTPClient     *http.Client
	CacheDir       string
	PollInterval   time.Duration
	EnableSSE      *bool
	LookupTimeout  time.Duration
	LookupCacheTTL time.Duration
	Metrics        *Metrics
	Logger         *slog.Logger
	NowFn          func() time.Time
}

// SegmentReplica maintains an atomically swapped in-memory Big Segment replica
// with SSE live invalidation, 30s ETag polling fallback, optional L2 disk CacheDir,
// and negative-only Bloom + remote lookup verification for lookup-mode cohorts.
type SegmentReplica struct {
	snap           atomic.Pointer[replicaSnapshot]
	baseURL        string
	apiKey         string
	sourceName     string
	httpClient     *http.Client
	sseClient      *http.Client
	cacheDir       string
	pollInterval   time.Duration
	enableSSE      bool
	lookupTimeout  time.Duration
	lookupCacheTTL time.Duration
	metrics        *Metrics
	logger         *slog.Logger
	nowFn          func() time.Time

	syncMu      sync.Mutex
	lookupMu    sync.RWMutex
	lookupCache map[string]lookupCacheEntry

	stopOnce sync.Once
	stopCh   chan struct{}
	wg       sync.WaitGroup
}

// NewSegmentReplica constructs a SegmentReplica and loads any persisted L2 disk cache.
func NewSegmentReplica(cfg SegmentReplicaConfig) *SegmentReplica {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	baseURL := normalizeSegmentBaseURL(cfg.Endpoint)
	baseParsed, _ := url.Parse(baseURL)
	safeRedirect := func(baseRedirect func(*http.Request, []*http.Request) error) func(*http.Request, []*http.Request) error {
		return func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			// Never leak SDK credentials across origins on HTTP redirects (301/302/307/308).
			sameOrigin := baseParsed != nil &&
				req.URL != nil &&
				strings.EqualFold(req.URL.Scheme, baseParsed.Scheme) &&
				strings.EqualFold(req.URL.Host, baseParsed.Host)
			if !sameOrigin {
				req.Header.Del("X-API-Key")
				req.Header.Del("Authorization")
			}
			if baseRedirect != nil {
				return baseRedirect(req, via)
			}
			return nil
		}
	}

	srcClient := cfg.HTTPClient
	if srcClient == nil {
		srcClient = &http.Client{Timeout: 10 * time.Second}
	}
	httpClient := &http.Client{
		Transport:     srcClient.Transport,
		Jar:           srcClient.Jar,
		Timeout:       srcClient.Timeout,
		CheckRedirect: safeRedirect(srcClient.CheckRedirect),
	}
	sseClient := &http.Client{
		Transport:     srcClient.Transport,
		CheckRedirect: safeRedirect(srcClient.CheckRedirect),
	}
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = defaultSegmentPollInterval
	}
	lookupTimeout := cfg.LookupTimeout
	if lookupTimeout <= 0 {
		lookupTimeout = defaultSegmentLookupTimeout
	}
	lookupTTL := cfg.LookupCacheTTL
	if lookupTTL <= 0 {
		lookupTTL = defaultSegmentLookupTTL
	}
	nowFn := cfg.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	enableSSE := true
	if cfg.EnableSSE != nil {
		enableSSE = *cfg.EnableSSE
	}

	r := &SegmentReplica{
		baseURL:        baseURL,
		apiKey:         strings.TrimSpace(cfg.APIKey),
		sourceName:     ResolveSourceName(cfg.SourceName, cfg.ServiceName, ""),
		httpClient:     httpClient,
		sseClient:      sseClient,
		cacheDir:       strings.TrimSpace(cfg.CacheDir),
		pollInterval:   poll,
		enableSSE:      enableSSE,
		lookupTimeout:  lookupTimeout,
		lookupCacheTTL: lookupTTL,
		metrics:        cfg.Metrics,
		logger:         logger,
		nowFn:          nowFn,
		lookupCache:    make(map[string]lookupCacheEntry),
		stopCh:         make(chan struct{}),
	}

	if r.cacheDir != "" {
		if loaded, err := r.loadDiskCache(); err == nil && loaded != nil {
			r.snap.Store(loaded)
		}
	}
	return r
}

func normalizeSegmentBaseURL(endpoint string) string {
	trimmed := strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if trimmed == "" || strings.EqualFold(trimmed, "disabled") {
		return ""
	}
	for _, suffix := range []string{
		"/relay/v1/segments/manifest",
		"/relay/v1/segments",
		"/v1/flag/configuration",
		"/ofrep/v1/evaluate/flags",
	} {
		if strings.HasSuffix(trimmed, suffix) {
			trimmed = strings.TrimSuffix(trimmed, suffix)
			break
		}
	}
	return strings.TrimRight(trimmed, "/")
}

// StaticSegmentSeed seeds an in-memory Big Segment replica without network I/O
// (ideal for unit tests, conformance suites, and local examples).
type StaticSegmentSeed struct {
	Entry   SegmentManifestEntry
	Digests [][32]byte
	Bloom   *BloomFilter
}

// SetStaticSnapshot atomically installs a static snapshot in memory.
func (r *SegmentReplica) SetStaticSnapshot(
	projectKey, envKey string,
	epoch int64,
	syncedAt time.Time,
	seeds []StaticSegmentSeed,
) {
	if syncedAt.IsZero() {
		syncedAt = r.nowFn()
	}
	segs := make([]loadedSegment, 0, len(seeds))
	for _, s := range seeds {
		segs = append(segs, loadedSegment{
			entry:   s.Entry,
			digests: sortAndDedupeDigests(s.Digests),
			bloom:   s.Bloom,
		})
	}
	snap := &replicaSnapshot{
		projectKey: projectKey,
		envKey:     envKey,
		epoch:      epoch,
		syncedAt:   syncedAt,
		segments:   segs,
	}
	r.syncMu.Lock()
	r.snap.Store(snap)
	r.clearLookupCache()
	if r.cacheDir != "" {
		_ = r.saveDiskCache(snap)
	}
	r.syncMu.Unlock()
	if r.metrics != nil {
		lag := r.nowFn().Sub(syncedAt).Seconds()
		if lag < 0 {
			lag = 0
		}
		r.metrics.RecordSegmentReplicaHealth(context.Background(), SegmentStatusOK, lag)
	}
}

// Epoch returns the currently loaded Big Segment epoch (0 if unloaded).
func (r *SegmentReplica) Epoch() int64 {
	if snap := r.snap.Load(); snap != nil {
		return snap.epoch
	}
	return 0
}

// Sync synchronizes the replica from the configured relay/control-plane endpoint.
// When an epoch is already loaded, it tries incremental /relay/v1/segments/delta first
// and transparently falls back to a full manifest + chunk sync if needed.
func (r *SegmentReplica) Sync(ctx context.Context) error {
	if r.baseURL == "" {
		return nil
	}
	r.syncMu.Lock()
	defer r.syncMu.Unlock()

	cur := r.snap.Load()
	if cur != nil && cur.epoch > 0 {
		applied, err := r.tryDeltaSync(ctx, cur)
		if err == nil && applied {
			return nil
		}
	}
	return r.fullSync(ctx, cur)
}

func (r *SegmentReplica) tryDeltaSync(ctx context.Context, cur *replicaSnapshot) (bool, error) {
	deltaURL := fmt.Sprintf("%s/relay/v1/segments/delta?sinceEpoch=%d", r.baseURL, cur.epoch)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, deltaURL, nil)
	if err != nil {
		return false, err
	}
	r.applyAuthHeaders(req)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		next := r.cloneSnapshotWithSyncTime(cur, r.nowFn())
		r.snap.Store(next)
		r.reportHealth(ctx, SegmentStatusOK, 0)
		return true, nil
	}
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict || resp.StatusCode == http.StatusGone {
		return false, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, fmt.Errorf("segment delta sync returned status %d", resp.StatusCode)
	}

	var delta SegmentDeltaResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxSegmentChunkBytes)).Decode(&delta); err != nil {
		return false, err
	}
	if delta.Reset || delta.ResetRequired || delta.FullSyncRequired {
		return false, nil
	}
	if delta.FromEpoch != nil && *delta.FromEpoch != cur.epoch {
		return false, nil
	}
	if delta.Epoch < cur.epoch {
		return false, nil
	}

	allEntries := make([]SegmentDeltaEntry, 0, len(delta.Segments)+len(delta.Changes))
	allEntries = append(allEntries, delta.Segments...)
	allEntries = append(allEntries, delta.Changes...)

	curKeys := make(map[string]struct{}, len(cur.segments))
	for _, existing := range cur.segments {
		curKeys[existing.entry.SegmentKey] = struct{}{}
	}
	deltaByKey := make(map[string]SegmentDeltaEntry, len(allEntries))
	for _, segDelta := range allEntries {
		// Newly introduced segment absent from current snapshot requires full manifest sync.
		if _, exists := curKeys[segDelta.SegmentKey]; !exists {
			return false, nil
		}
		deltaByKey[segDelta.SegmentKey] = segDelta
	}

	nextSegs := make([]loadedSegment, len(cur.segments))
	for i, existing := range cur.segments {
		d, hasDelta := deltaByKey[existing.entry.SegmentKey]
		if !hasDelta {
			nextSegs[i] = existing
			continue
		}
		// Lookup-mode generation changes need a valid replacement Bloom filter or full sync.
		if existing.entry.effectiveMode() == SegmentModeLookup {
			if d.Bloom == nil {
				return false, nil
			}
			bf, err := r.loadBloom(ctx, d.Bloom)
			if err != nil || bf == nil {
				return false, nil
			}
			updatedEntry := existing.entry
			if d.GenerationID != "" {
				updatedEntry.GenerationID = d.GenerationID
			}
			nextSegs[i] = loadedSegment{
				entry:   updatedEntry,
				digests: existing.digests,
				bloom:   bf,
			}
			continue
		}
		addedHex := append([]string(nil), d.Added...)
		addedHex = append(addedHex, d.AddedDigests...)
		addedHex = append(addedHex, d.AddDigests...)
		removedHex := append([]string(nil), d.Removed...)
		removedHex = append(removedHex, d.RemovedDigests...)
		removedHex = append(removedHex, d.RemoveDigests...)

		added := make([][32]byte, 0, len(addedHex))
		for _, hx := range addedHex {
			parsed, err := parseDigestHex(hx)
			if err != nil {
				return false, err
			}
			added = append(added, parsed)
		}
		removed := make([][32]byte, 0, len(removedHex))
		for _, hx := range removedHex {
			parsed, err := parseDigestHex(hx)
			if err != nil {
				return false, err
			}
			removed = append(removed, parsed)
		}

		updatedEntry := existing.entry
		if d.GenerationID != "" {
			updatedEntry.GenerationID = d.GenerationID
		}
		baseDigests := existing.digests
		if d.ClearAll {
			baseDigests = nil
		}
		nextBloom := existing.bloom
		if d.Bloom != nil {
			bf, err := r.loadBloom(ctx, d.Bloom)
			if err != nil {
				return false, err
			}
			nextBloom = bf
		}
		nextSegs[i] = loadedSegment{
			entry:   updatedEntry,
			digests: applyDigestDelta(baseDigests, added, removed),
			bloom:   nextBloom,
		}
	}

	now := r.nowFn()
	next := &replicaSnapshot{
		projectKey: cur.projectKey,
		envKey:     cur.envKey,
		epoch:      delta.Epoch,
		etag:       cur.etag,
		syncedAt:   now,
		segments:   nextSegs,
	}
	if r.cacheDir != "" {
		if err := r.saveDiskCache(next); err != nil {
			r.logger.Warn("toggle segment L2 disk cache write failed", "error", err.Error())
		}
	}
	r.snap.Store(next)
	r.clearLookupCache()
	r.reportHealth(ctx, SegmentStatusOK, 0)
	return true, nil
}

func (r *SegmentReplica) fullSync(ctx context.Context, cur *replicaSnapshot) error {
	manifestURL := r.baseURL + "/relay/v1/segments/manifest"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, manifestURL, nil)
	if err != nil {
		return err
	}
	r.applyAuthHeaders(req)
	if cur != nil && cur.etag != "" {
		req.Header.Set("If-None-Match", cur.etag)
	}

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && cur != nil {
		next := r.cloneSnapshotWithSyncTime(cur, r.nowFn())
		r.snap.Store(next)
		r.reportHealth(ctx, SegmentStatusOK, 0)
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("segment manifest fetch returned status %d", resp.StatusCode)
	}

	var manifest SegmentManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&manifest); err != nil {
		return fmt.Errorf("decode segment manifest: %w", err)
	}

	existingByGen := make(map[string]loadedSegment)
	if cur != nil {
		for _, s := range cur.segments {
			existingByGen[s.entry.SegmentKey+"@"+s.entry.GenerationID] = s
		}
	}

	nextSegs := make([]loadedSegment, 0, len(manifest.Segments))
	for _, entry := range manifest.Segments {
		cacheKey := entry.SegmentKey + "@" + entry.GenerationID
		if prev, ok := existingByGen[cacheKey]; ok && entry.GenerationID != "" &&
			prev.entry.effectiveMode() == entry.effectiveMode() {
			nextSegs = append(nextSegs, loadedSegment{
				entry:   entry,
				digests: prev.digests,
				bloom:   prev.bloom,
			})
			continue
		}

		loaded := loadedSegment{entry: entry}
		switch entry.effectiveMode() {
		case SegmentModeLookup:
			if entry.Bloom != nil {
				bf, err := r.loadBloom(ctx, entry.Bloom)
				if err != nil {
					return fmt.Errorf("load bloom for %s: %w", entry.SegmentKey, err)
				}
				loaded.bloom = bf
			}
		default:
			var allDigests [][32]byte
			chunks := make([]SegmentChunkMeta, len(entry.Chunks))
			copy(chunks, entry.Chunks)
			sort.Slice(chunks, func(i, j int) bool {
				return chunks[i].chunkIndex() < chunks[j].chunkIndex()
			})
			for _, ch := range chunks {
				part, err := r.fetchChunk(ctx, entry, ch)
				if err != nil {
					return fmt.Errorf("fetch chunk %d for %s: %w", ch.chunkIndex(), entry.SegmentKey, err)
				}
				allDigests = append(allDigests, part...)
			}
			loaded.digests = sortAndDedupeDigests(allDigests)
		}
		nextSegs = append(nextSegs, loaded)
	}

	now := r.nowFn()
	next := &replicaSnapshot{
		projectKey: manifest.ProjectKey,
		envKey:     manifest.effectiveEnvKey(),
		epoch:      manifest.Epoch,
		etag:       resp.Header.Get("ETag"),
		syncedAt:   now,
		segments:   nextSegs,
	}
	if r.cacheDir != "" {
		if err := r.saveDiskCache(next); err != nil {
			r.logger.Warn("toggle segment L2 disk cache write failed", "error", err.Error())
		}
	}
	r.snap.Store(next)
	r.clearLookupCache()
	r.reportHealth(ctx, SegmentStatusOK, 0)
	return nil
}

func (r *SegmentReplica) fetchChunk(ctx context.Context, entry SegmentManifestEntry, ch SegmentChunkMeta) ([][32]byte, error) {
	chunkURL := r.resolveURL(ch.URL)
	if chunkURL == "" {
		chunkURL = fmt.Sprintf(
			"%s/relay/v1/segments/snapshot/%s/%s/chunk/%d",
			r.baseURL,
			url.PathEscape(entry.SegmentKey),
			url.PathEscape(entry.GenerationID),
			ch.chunkIndex(),
		)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, chunkURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", "identity")
	r.applyAuthHeadersForURL(req)

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("chunk fetch returned HTTP %d", resp.StatusCode)
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, maxSegmentChunkBytes+1))
	if err != nil {
		return nil, err
	}
	if len(payload) > maxSegmentChunkBytes {
		return nil, fmt.Errorf("chunk payload exceeds max size %d bytes", maxSegmentChunkBytes)
	}
	if ch.SHA256 != "" {
		sum := sha256.Sum256(payload)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(ch.SHA256)) {
			return nil, fmt.Errorf("chunk sha256 mismatch for %s chunk %d", entry.SegmentKey, ch.chunkIndex())
		}
	}
	return DecodeSortedDigests(payload)
}

func (r *SegmentReplica) loadBloom(ctx context.Context, meta *SegmentBloomMeta) (*BloomFilter, error) {
	var raw []byte
	var err error
	switch {
	case meta.BitsBase64 != "":
		raw, err = base64.StdEncoding.DecodeString(strings.TrimSpace(meta.BitsBase64))
	case meta.BitsHex != "":
		raw, err = hex.DecodeString(strings.TrimSpace(meta.BitsHex))
	case meta.URL != "":
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, r.resolveURL(meta.URL), nil)
		if reqErr != nil {
			return nil, reqErr
		}
		r.applyAuthHeadersForURL(req)
		resp, doErr := r.httpClient.Do(req)
		if doErr != nil {
			return nil, doErr
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return nil, fmt.Errorf("bloom fetch returned HTTP %d", resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, maxSegmentChunkBytes+1))
		if err == nil && len(raw) > maxSegmentChunkBytes {
			return nil, fmt.Errorf("bloom payload exceeds max size %d bytes", maxSegmentChunkBytes)
		}
	default:
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if meta.SHA256 != "" {
		sum := sha256.Sum256(raw)
		if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(meta.SHA256)) {
			return nil, errors.New("bloom sha256 mismatch")
		}
	}
	return ParseBloomFilter(raw, meta.NumBits, meta.NumHashes)
}

func (r *SegmentReplica) resolveURL(rawURL string) string {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "http://") || strings.HasPrefix(trimmed, "https://") {
		return trimmed
	}
	if strings.HasPrefix(trimmed, "/") {
		return r.baseURL + trimmed
	}
	return r.baseURL + "/" + trimmed
}

// Start launches background SSE invalidation streaming (when enabled) and the
// 30-second ETag fallback polling loop.
func (r *SegmentReplica) Start(ctx context.Context) {
	if r.baseURL == "" {
		return
	}

	// Polling fallback loop (always active even if SSE drops).
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		ticker := time.NewTicker(r.pollInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			case <-ticker.C:
				syncCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
				if err := r.Sync(syncCtx); err != nil {
					r.logger.Warn("toggle segment replica poll failed; retaining LKG snapshot", "error", err.Error())
				}
				cancel()
			}
		}
	}()

	if !r.enableSSE {
		return
	}

	// SSE invalidation stream listener on /relay/v1/segments/stream.
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		backoff := 500 * time.Millisecond
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.stopCh:
				return
			default:
			}
			err := r.consumeSSE(ctx)
			if ctx.Err() != nil {
				return
			}
			select {
			case <-r.stopCh:
				return
			default:
			}
			if err == nil {
				backoff = 500 * time.Millisecond
			}
			timer := time.NewTimer(backoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-r.stopCh:
				timer.Stop()
				return
			case <-timer.C:
			}
			backoff *= 2
			if backoff > 30*time.Second {
				backoff = 30 * time.Second
			}
		}
	}()
}

func (r *SegmentReplica) consumeSSE(ctx context.Context) error {
	streamCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		select {
		case <-r.stopCh:
			cancel()
		case <-streamCtx.Done():
		}
	}()

	req, err := http.NewRequestWithContext(streamCtx, http.MethodGet, r.baseURL+"/relay/v1/segments/stream", nil)
	if err != nil {
		return err
	}
	r.applyAuthHeaders(req)
	req.Header.Set("Accept", "text/event-stream")

	resp, err := r.sseClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("segment SSE stream returned HTTP %d", resp.StatusCode)
	}

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16*1024), 256*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if payload == "" {
			continue
		}
		var ev struct {
			Epoch int64 `json:"epoch"`
		}
		if json.Unmarshal([]byte(payload), &ev) == nil && ev.Epoch > 0 && ev.Epoch <= r.Epoch() {
			continue
		}
		syncCtx, syncCancel := context.WithTimeout(streamCtx, 10*time.Second)
		_ = r.Sync(syncCtx)
		syncCancel()
	}
	return scanner.Err()
}

// Stop shuts down background polling and SSE goroutines cleanly.
func (r *SegmentReplica) Stop() {
	r.stopOnce.Do(func() {
		close(r.stopCh)
	})
	r.wg.Wait()
}

// Enrich resolves all active Big Segment slots for sanitizedCtx and returns:
//   - toggleObj: map injected at context["toggle"] = {"seg": {...}, "st": ..., "epoch": ...}
//   - bigSegmentsStatus: "HEALTHY" or "BIG_SEGMENT_STALE" for resolution metadata.
func (r *SegmentReplica) Enrich(ctx context.Context, sanitizedCtx map[string]any) (map[string]any, string) {
	snap := r.snap.Load()
	if snap == nil {
		r.reportHealth(ctx, SegmentStatusUnavailable, 0)
		return map[string]any{
			"seg":   map[string]any{},
			"st":    SegmentStatusUnavailable,
			"epoch": int64(0),
		}, BigSegmentsStatusStoreError
	}

	now := r.nowFn()
	lag := now.Sub(snap.syncedAt)
	if lag < 0 {
		lag = 0
	}

	segSlots := make(map[string]any, len(snap.segments))
	overallSt := SegmentStatusOK
	bigStatus := BigSegmentsStatusHealthy

	if len(snap.segments) == 0 && lag > time.Duration(defaultMaxStalenessSeconds)*time.Second {
		overallSt = SegmentStatusStale
		bigStatus = BigSegmentsStatusStale
	}

	for _, seg := range snap.segments {
		maxStaleSec := seg.entry.effectiveMaxStalenessSeconds()
		isStale := maxStaleSec > 0 && lag > time.Duration(maxStaleSec)*time.Second
		if isStale {
			overallSt = SegmentStatusStale
			bigStatus = BigSegmentsStatusStale
			if seg.entry.effectiveStaleBehavior() == StaleBehaviorFailClosed {
				r.recordLookup(ctx, "unknown", metricModeName(seg.entry.effectiveMode()), 0)
				continue
			}
		}

		start := time.Now()
		mode := seg.entry.effectiveMode()
		metricMode := metricModeName(mode)
		attrs := seg.entry.effectiveAttributes()
		canonical, ok := CanonicalizeSubjectTuple(attrs, seg.entry.effectiveNormalizers(), sanitizedCtx)
		if !ok {
			// Missing or empty subject attribute -> unknown -> omit slot!
			r.recordLookup(ctx, "unknown", metricMode, time.Since(start))
			continue
		}

		pepper := seg.entry.effectivePepper()
		switch mode {
		case SegmentModeLookup:
			member, resolved := r.resolveLookupMode(ctx, snap, seg, canonical, pepper, sanitizedCtx)
			elapsed := time.Since(start)
			if !resolved {
				r.recordLookup(ctx, "unknown", metricMode, elapsed)
				continue
			}
			segSlots[seg.entry.Slot] = member
			if member {
				r.recordLookup(ctx, "member", metricMode, elapsed)
			} else {
				r.recordLookup(ctx, "non_member", metricMode, elapsed)
			}
		default:
			if pepper == "" {
				r.recordLookup(ctx, "unknown", metricMode, time.Since(start))
				continue
			}
			digest := ComputeBigSegmentDigest(pepper, snap.projectKey, snap.envKey, seg.entry.SegmentKey, canonical)
			found := containsDigest(seg.digests, digest)
			elapsed := time.Since(start)
			segSlots[seg.entry.Slot] = found
			if found {
				r.recordLookup(ctx, "member", metricMode, elapsed)
			} else {
				r.recordLookup(ctx, "non_member", metricMode, elapsed)
			}
		}
	}

	r.reportHealth(ctx, overallSt, lag.Seconds())
	return map[string]any{
		"seg":   segSlots,
		"st":    overallSt,
		"epoch": snap.epoch,
	}, bigStatus
}

func metricModeName(mode string) string {
	if mode == SegmentModeLookup {
		return "lookup"
	}
	return "replica"
}

func (r *SegmentReplica) resolveLookupMode(
	ctx context.Context,
	snap *replicaSnapshot,
	seg loadedSegment,
	canonical string,
	pepper string,
	_ map[string]any,
) (bool, bool) {
	if pepper == "" {
		// Fail closed without leaking raw subject PII when pepperKey is absent (parity with Node & Python).
		return false, false
	}
	digest := ComputeBigSegmentDigest(pepper, snap.projectKey, snap.envKey, seg.entry.SegmentKey, canonical)
	// Negative-only Bloom filter: false guarantees non-member with 0 network RTT.
	if seg.bloom != nil && !seg.bloom.MightContain(digest) {
		return false, true
	}
	digestHex := hex.EncodeToString(digest[:])

	cacheKey := seg.entry.SegmentKey + "|" + seg.entry.GenerationID + "|" + canonical
	now := r.nowFn()
	r.lookupMu.RLock()
	if cached, exists := r.lookupCache[cacheKey]; exists && now.Before(cached.expiresAt) {
		r.lookupMu.RUnlock()
		return cached.member, true
	}
	r.lookupMu.RUnlock()

	if r.baseURL == "" {
		return false, false
	}

	reqBody := SegmentLookupRequest{
		SegmentKey:   seg.entry.SegmentKey,
		GenerationID: seg.entry.GenerationID,
		Digest:       digestHex,
		DigestHex:    digestHex,
	}

	raw, err := json.Marshal(reqBody)
	if err != nil {
		return false, false
	}
	reqCtx, cancel := context.WithTimeout(ctx, r.lookupTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.baseURL+"/relay/v1/segments/lookup", bytes.NewReader(raw))
	if err != nil {
		return false, false
	}
	r.applyAuthHeaders(req)
	req.Header.Set("Content-Type", "application/json")

	resp, err := r.httpClient.Do(req)
	if err != nil {
		return false, false
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false, false
	}
	var parsed SegmentLookupResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&parsed); err != nil {
		return false, false
	}

	ttl := r.lookupCacheTTL
	if parsed.TTLSeconds > 0 {
		ttl = time.Duration(parsed.TTLSeconds) * time.Second
	}
	r.lookupMu.Lock()
	if len(r.lookupCache) >= maxLookupCacheEntries {
		clear(r.lookupCache)
	}
	r.lookupCache[cacheKey] = lookupCacheEntry{
		member:    parsed.Member,
		expiresAt: r.nowFn().Add(ttl),
	}
	r.lookupMu.Unlock()
	return parsed.Member, true
}

func (r *SegmentReplica) clearLookupCache() {
	r.lookupMu.Lock()
	clear(r.lookupCache)
	r.lookupMu.Unlock()
}

func (r *SegmentReplica) cloneSnapshotWithSyncTime(cur *replicaSnapshot, t time.Time) *replicaSnapshot {
	return &replicaSnapshot{
		projectKey: cur.projectKey,
		envKey:     cur.envKey,
		epoch:      cur.epoch,
		etag:       cur.etag,
		syncedAt:   t,
		segments:   cur.segments,
	}
}

func (r *SegmentReplica) applyAuthHeaders(req *http.Request) {
	req.Header.Set("User-Agent", UserAgent())
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Toggle-SDK", "toggle-go/"+Version)
	if r.sourceName != "" {
		req.Header.Set("X-Toggle-Source-Name", r.sourceName)
		req.Header.Set("X-Toggle-Service", r.sourceName)
	}
	if r.apiKey != "" {
		req.Header.Set("X-API-Key", r.apiKey)
		req.Header.Set("Authorization", "Bearer "+r.apiKey)
	}
}

func (r *SegmentReplica) applyAuthHeadersForURL(req *http.Request) {
	req.Header.Set("User-Agent", UserAgent())
	if r.apiKey == "" || req.URL == nil || r.baseURL == "" {
		return
	}
	baseParsed, err := url.Parse(r.baseURL)
	if err != nil {
		return
	}
	if strings.EqualFold(req.URL.Scheme, baseParsed.Scheme) &&
		strings.EqualFold(req.URL.Host, baseParsed.Host) {
		req.Header.Set("X-Toggle-SDK", "toggle-go/"+Version)
		if r.sourceName != "" {
			req.Header.Set("X-Toggle-Source-Name", r.sourceName)
			req.Header.Set("X-Toggle-Service", r.sourceName)
		}
		req.Header.Set("X-API-Key", r.apiKey)
		req.Header.Set("Authorization", "Bearer "+r.apiKey)
	}
}

func (r *SegmentReplica) recordLookup(ctx context.Context, outcome, mode string, elapsed time.Duration) {
	if r.metrics != nil {
		r.metrics.RecordSegmentLookup(ctx, outcome, mode, elapsed)
	}
}

func (r *SegmentReplica) reportHealth(ctx context.Context, status string, lagSeconds float64) {
	if r.metrics != nil {
		r.metrics.RecordSegmentReplicaHealth(ctx, status, lagSeconds)
	}
}

func (r *SegmentReplica) cacheFilePath() string {
	return filepath.Join(r.cacheDir, "segments-replica-v1.json")
}

func (r *SegmentReplica) saveDiskCache(snap *replicaSnapshot) error {
	if r.cacheDir == "" || snap == nil {
		return nil
	}
	if err := os.MkdirAll(r.cacheDir, 0o700); err != nil {
		return err
	}
	persisted := persistedReplicaCache{
		ProjectKey: snap.projectKey,
		EnvKey:     snap.envKey,
		Epoch:      snap.epoch,
		ETag:       snap.etag,
		SyncedAt:   snap.syncedAt,
		Segments:   make([]persistedSegment, 0, len(snap.segments)),
	}
	for _, s := range snap.segments {
		ps := persistedSegment{Entry: s.entry}
		if len(s.digests) > 0 {
			zstdBytes, err := EncodeSortedDigestsZstd(s.digests)
			if err != nil {
				return err
			}
			ps.DigestsB64 = base64.StdEncoding.EncodeToString(zstdBytes)
		}
		if s.bloom != nil {
			ps.BloomB64 = base64.StdEncoding.EncodeToString(s.bloom.Bytes())
			ps.BloomBits = s.bloom.NumBits()
			ps.BloomK = s.bloom.NumHashes()
		}
		persisted.Segments = append(persisted.Segments, ps)
	}
	raw, err := json.Marshal(persisted)
	if err != nil {
		return err
	}
	tmpFile, err := os.CreateTemp(r.cacheDir, "segments-replica-v1-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanup := func() { _ = os.Remove(tmpPath) }
	if err := tmpFile.Chmod(0o600); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return err
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmpPath, r.cacheFilePath()); err != nil {
		cleanup()
		return err
	}
	return nil
}

func (r *SegmentReplica) loadDiskCache() (*replicaSnapshot, error) {
	raw, err := os.ReadFile(r.cacheFilePath())
	if err != nil {
		return nil, err
	}
	var persisted persistedReplicaCache
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil, err
	}
	segs := make([]loadedSegment, 0, len(persisted.Segments))
	for _, ps := range persisted.Segments {
		ls := loadedSegment{entry: ps.Entry}
		if ps.DigestsB64 != "" {
			b, err := base64.StdEncoding.DecodeString(ps.DigestsB64)
			if err != nil {
				return nil, err
			}
			digests, err := DecodeSortedDigests(b)
			if err != nil {
				return nil, err
			}
			ls.digests = digests
		}
		if ps.BloomB64 != "" {
			b, err := base64.StdEncoding.DecodeString(ps.BloomB64)
			if err != nil {
				return nil, err
			}
			bf, err := ParseBloomFilter(b, ps.BloomBits, ps.BloomK)
			if err != nil {
				return nil, err
			}
			ls.bloom = bf
		}
		segs = append(segs, ls)
	}
	return &replicaSnapshot{
		projectKey: persisted.ProjectKey,
		envKey:     persisted.EnvKey,
		epoch:      persisted.Epoch,
		etag:       persisted.ETag,
		syncedAt:   persisted.SyncedAt,
		segments:   segs,
	}, nil
}
