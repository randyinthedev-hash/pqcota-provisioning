// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning_test

import (
	"context"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	discoveryv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/discovery/v1"
	provisioningv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/provisioning/v1"
	"github.com/randyinthedev-hash/pqcota-inventory/pkg/inventory/history"
	"github.com/randyinthedev-hash/pqcota-provisioning/pkg/provisioning"
)

// v0.29.0: 이력은 v2 지문으로 접는다. v1은 새 JCA 칸을 덮지 않아, v1이 같고 내용이 다른 스냅샷 둘이 한 노드에
// 따로 있을 수 있다. v1 내용 참조는 그때 고르지 않고 풀지 않는다(모호). v2 내용 참조는 그 둘을 가른다.

type refStore interface {
	history.SnapshotLookup
	history.ObservationRestorer
	AppendObservation(*history.Snapshot, history.ObservationInput) (history.ObservationRef, error)
}

func refSnap(id, node, summary string) *history.Snapshot {
	return &history.Snapshot{ID: id, NodeID: node, RulesetVersion: "r", Findings: []*discoveryv1.Finding{{Id: "j",
		RuntimeAxes: &discoveryv1.Finding_Jca{Jca: &discoveryv1.JcaAxes{AppKeyKind: "jar-path", ProvidersSummary: summary}}}}}
}

func refSource(t *testing.T, node, name string) history.ReceivedSource {
	t.Helper()
	r := &discoveryv1.CollectionResult{Envelope: &commonv1.Envelope{CollectorId: "network-collector", TargetNodeId: node},
		ObservedEdges: []*discoveryv1.ObservedEdge{{SrcNodeId: node, DstAddr: "10.0.0." + name, Port: 443, ObservedCount: 1}}}
	h, err := history.ResultHash(history.ResultHashRule, r)
	if err != nil {
		t.Fatal(err)
	}
	return history.ReceivedSource{SourceResult: history.SourceResult{HashRule: history.ResultHashRule, Hash: h, NodeID: node,
		CollectorID: "network-collector", Result: r},
		Receipts: []history.Receipt{{Verification: history.VerificationVerified, VerifyMode: history.VerifyModeCollectorBound,
			KeyFingerprint: "sha256:" + name, Signature: "sig-" + name, Copies: 1}}}
}

// load — 보통 적재. 관측이 가리킨 스냅샷 id를 돌려준다(접혔으면 앞 스냅샷).
func load(t *testing.T, st refStore, s *history.Snapshot, result string) string {
	t.Helper()
	if _, err := st.AppendObservation(s, history.ObservationInput{ProcessingKey: "X",
		Sources: []history.ReceivedSource{refSource(t, s.NodeID, result)}}); err != nil {
		t.Fatalf("load %s: %v", s.ID, err)
	}
	return s.ID
}

// restoreOld — v0.29.0 전에 쓴 스냅샷(v2 없음)을 복원으로 만든다. 업그레이드 전 이력의 행과 같은 꼴이다.
func restoreOld(t *testing.T, st refStore, s *history.Snapshot, result string) {
	t.Helper()
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	src := refSource(t, s.NodeID, result)
	recv := []history.ReceivedSource{src}
	skey := history.SourcesKey(recv)
	s.CreatedAt = at
	sr := src.SourceResult
	sr.StoredAt = at
	if _, err := st.RestoreObservation(history.RestoreInput{NodeID: s.NodeID, RulesetVersion: s.RulesetVersion,
		ObservationKey: history.ObservationKey(skey, "X"), ProcessingKey: "X", SourcesKey: skey, OriginalSeq: 1, LoadedAt: at,
		Sources: []history.SourceResult{sr}, Snapshot: s, ContentHashV1: history.ContentHashV1(s),
		Attempts: []history.RestoreAttempt{{At: at, Outcome: history.OutcomeCreated, Sources: recv}}}); err != nil {
		t.Fatalf("restore %s: %v", s.ID, err)
	}
}

func fmtRef(format, node, digest string) *provisioningv1.SnapshotReference {
	return &provisioningv1.SnapshotReference{SourceNodeId: node, Reference: &provisioningv1.SnapshotReference_Content{
		Content: &provisioningv1.SnapshotContentReference{FormatVersion: format, Digest: digest, RulesetVersion: "r"}}}
}

func runContentRefsV2(t *testing.T, st refStore) {
	v1, v2 := history.SnapshotContentFormatV1, history.SnapshotContentFormatV2

	// 1. v1이 같고 v2가 다른 두 스냅샷.
	a, b := refSnap("amb-a", "amb", ""), refSnap("amb-b", "amb", "varies (2 variants)")
	if history.ContentHashV1(a) != history.ContentHashV1(b) || history.ContentHashV2(a) == history.ContentHashV2(b) {
		t.Fatal("fixture: want the same v1 and different v2")
	}
	ha1, ha2, hb2 := history.ContentHashV1(a), history.ContentHashV2(a), history.ContentHashV2(b)
	load(t, st, a, "a")
	load(t, st, b, "b")
	res := provisioning.ResolveReference(st, fmtRef(v1, "amb", ha1), "j")
	if res.GetResolvedSnapshotId() != "" || !strings.Contains(res.GetReason(), "ambiguous reference") ||
		!strings.Contains(res.GetReason(), "amb-a") || !strings.Contains(res.GetReason(), "amb-b") {
		t.Errorf("ambiguous v1: resolved %q, reason %q", res.GetResolvedSnapshotId(), res.GetReason())
	}
	if provisioning.IsInvalidReference(res) || len(provisioning.Unresolved([]*provisioningv1.SnapshotResolution{res})) != 1 {
		t.Errorf("ambiguous v1: want an unresolved (incomplete) reference that is not an invalid shape")
	}
	for want, d := range map[string]string{"amb-a": ha2, "amb-b": hb2} {
		if got := provisioning.ResolveReference(st, fmtRef(v2, "amb", d), "j"); got.GetResolvedSnapshotId() != want {
			t.Errorf("v2 reference to %s: resolved %q, reason %q", want, got.GetResolvedSnapshotId(), got.GetReason())
		}
	}
	if got := provisioning.ResolveReference(st, fmtRef(v2, "amb", ha2), "other"); got.GetResolvedSnapshotId() != "" ||
		!strings.Contains(got.GetReason(), "mispaired") {
		t.Errorf("v2 reference with a finding not in the snapshot: %q", got.GetReason())
	}

	// 2. 업그레이드 자국: 옛 행(v2 없음)과 같은 내용의 새 행. 내용이 하나라 모호하지 않다 — 가장 최근 행으로 푼다.
	old, nw := refSnap("dup-old", "dup", ""), refSnap("dup-new", "dup", "")
	restoreOld(t, st, old, "a")
	if got := load(t, st, nw, "b"); got != "dup-new" {
		t.Fatalf("fixture: the first load after the upgrade folded into %s", got)
	}
	if got := provisioning.ResolveReference(st, fmtRef(v1, "dup", history.ContentHashV1(nw)), "j"); got.GetResolvedSnapshotId() != "dup-new" {
		t.Errorf("v1 reference to one content in two rows: resolved %q, reason %q", got.GetResolvedSnapshotId(), got.GetReason())
	}
	if got := provisioning.ResolveReference(st, fmtRef(v2, "dup", history.ContentHashV2(nw)), "j"); got.GetResolvedSnapshotId() != "dup-new" {
		t.Errorf("v2 reference after the upgrade: resolved %q, reason %q", got.GetResolvedSnapshotId(), got.GetReason())
	}

	// 3. v0.29.0 전에 쓴 스냅샷뿐인 노드: v2로는 찾히지 않고 그 까닭을 말한다. v1로는 찾힌다.
	only := refSnap("old-only", "old", "")
	restoreOld(t, st, only, "a")
	got := provisioning.ResolveReference(st, fmtRef(v2, "old", history.ContentHashV2(only)), "j")
	if got.GetResolvedSnapshotId() != "" || !strings.Contains(got.GetReason(), "stored before v0.29.0") {
		t.Errorf("v2 reference to a pre-v0.29.0 snapshot: resolved %q, reason %q", got.GetResolvedSnapshotId(), got.GetReason())
	}
	if got := provisioning.ResolveReference(st, fmtRef(v1, "old", history.ContentHashV1(only)), "j"); got.GetResolvedSnapshotId() != "old-only" {
		t.Errorf("v1 reference to a pre-v0.29.0 snapshot: resolved %q, reason %q", got.GetResolvedSnapshotId(), got.GetReason())
	}
}

func TestContentRefsV2Mem(t *testing.T) { runContentRefsV2(t, history.NewMemStore()) }

func TestContentRefsV2Pg(t *testing.T) {
	dsn := os.Getenv("PQCOTA_TEST_DSN")
	if dsn == "" {
		t.Skip("PQCOTA_TEST_DSN is not set — skipping the Postgres integration test")
	}
	st, err := history.NewPgStoreIn(context.Background(), dsn, "refv2-"+strconv.FormatInt(time.Now().UnixNano(), 36))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	runContentRefsV2(t, st)
}

// v2 형식은 아는 형식이다. 이력이 없으면 모양만 본다.
func TestContentRefV2ShapeIsKnown(t *testing.T) {
	res := provisioning.ResolveReference(nil, fmtRef(history.SnapshotContentFormatV2, "n", digest64), "")
	if provisioning.IsInvalidReference(res) {
		t.Errorf("v2 content reference is invalid: %q", res.GetReason())
	}
}

// v1 참조가 모호한지 가릴 수 없는 조회(SnapshotLookupV2가 없다)는 가장 최근 것으로 풀지 않는다.
func TestContentRefWithoutFullLookupIsNotResolved(t *testing.T) {
	res := provisioning.ResolveReference(fakeHist{}, fmtRef(history.SnapshotContentFormatV1, "n", digest64), "")
	if res.GetResolvedSnapshotId() != "" || !strings.Contains(res.GetReason(), "cannot look up") {
		t.Errorf("got %q, %q", res.GetResolvedSnapshotId(), res.GetReason())
	}
}
