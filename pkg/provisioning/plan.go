// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning

import (
	"errors"
	"fmt"
	"slices"

	provisioningv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/provisioning/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/registry"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/sign"
)

// ErrNotFinalized — FINALIZED 아닌 계획을 실행 근거로 쓰려 할 때(§3.7 최강 게이트).
var ErrNotFinalized = errors.New("plan not finalized — refusing to provision")

// ErrNotActionable — 절차는 끝났는데(FINALIZED·서명·조치 있음) 그 조치로 할 수 있는 것이
// 없을 때. ErrNotFinalized와 가르는 이유는 **고칠 자리가 다르기** 때문이다: 앞엣것은 승인
// 절차로 돌아가라는 말이고, 이것은 계획의 내용을 채우라는 말이다.
var ErrNotActionable = errors.New("plan is finalized but an action cannot be acted on — refusing to provision")

// Executable — 확정 계획이 프로비저닝 실행 근거로 유효한지 검증한다(§3.7 Inventory→Deploy 게이트).
// 규칙은 두 층이다. **절차**: FINALIZED 상태 + 승인 서명(§3.3③) + 조치 최소 1건.
// **내용**: 조치마다 대상 노드가 있고 무엇을 할지가 정해져 있을 것. 파생이 아니라 실행 직전 관문이다.
//
// 승인 서명은 여기서 **개수만 센다.** 값이 유효한지·누구의 것인지는 키가 있어야 알 수 있고,
// 이 함수는 계약 규칙이라 키 재료를 들지 않는다. 그 확인은 sign.VerifyApprovals가 하고
// pqcota-provision이 PQCOTA_APPROVAL_KEYS로 배선한다. 즉 **여기를 통과했다고 승인이 확인된
// 것은 아니다** — 둘은 다른 질문이고, 답하는 자리도 다르다.
//
// 되짚을 수 있는가(§1.2 — derived_from_snapshot_id·ruleset_version·finding_id)는 여기서 막지
// 않는다. 비어도 실행은 되기 때문이다. 그쪽은 TraceabilityWarnings가 표면화한다.
//
// GATE: 배선 필수
//
// ★ 경계(§5): 이 함수는 전 컴포넌트가 공유하는 "실행 근거" 계약 규칙일 뿐이다.
// 실제 단계적 실행·오케스트레이션(drain·rolling·게이트·롤백)은 하지 않는다(§4.3).
func Executable(p *provisioningv1.FinalizedPlan) error {
	if p == nil {
		return fmt.Errorf("%w: nil", ErrNotFinalized)
	}
	if p.GetStatus() != provisioningv1.PlanStatus_PLAN_STATUS_FINALIZED {
		return fmt.Errorf("%w: status=%s", ErrNotFinalized, p.GetStatus())
	}
	if len(p.GetApprovalSignatures()) == 0 {
		return fmt.Errorf("%w: no approval signature", ErrNotFinalized)
	}
	if len(p.GetActions()) == 0 {
		return fmt.Errorf("%w: no actions", ErrNotFinalized)
	}
	// 정규형이 모호한 계획(문자열 속 NUL)은 승인 검증과 상관없이 막는다. 승인을 확인하지 않는 경로
	// (--allow-unverified-approvals)도 여기는 지나므로, 그런 계획이 생성기로 넘어가지 않는다.
	if err := sign.CheckPlanText(p); err != nil {
		return err
	}
	// 절차만 보고 내용을 안 보면, **확정 도장은 찍혔는데 실행할 수 없는 계획**이 게이트를 지난다.
	// 상태·서명·건수는 계획이 어떻게 만들어졌는지에 대한 것이고, 아래는 그 계획으로 무엇을
	// 할 수 있는지에 대한 것이다. §3.7이 확정 계획을 유일한 실행 근거라고 했으니 후자도 봐야 한다.
	return actionable(p)
}

// actionable — 내용 층. 조치마다 대상 노드가 있고 무엇을 할지가 정해져 있나.
//
// Executable과 PrepareApproval이 함께 쓴다. 승인 전에도 이것을 묻는 이유는, 여기서 걸리는
// 계획에 서명이 붙으면 **승인은 됐는데 실행할 수 없는 계획**이 생기기 때문이다 — 그것은
// 승인자가 책임진 것이 무엇인지 말할 수 없는 상태다.
func actionable(p *provisioningv1.FinalizedPlan) error {
	// 조치 id는 비어 있지 않고 **계획 전체에서** 고유해야 한다(v0.11.0). 배치 경로와 실행 기록 id(plan_id:action_id)가
	// 조치 id에서 나오므로, id가 겹치면 둘째 조치의 config가 플레이북에서 알리지 않고 빠지고 실행은 성공으로 끝났다
	// (pqcota-test-reports/2026-duplicate-action-id/). 노드가 달라도 기록 id가 겹치므로 노드와 상관없이 본다.
	seen := map[string]int{}
	for i, a := range p.GetActions() {
		if a.GetId() == "" {
			return fmt.Errorf("%w: action[%d] (node=%s) has no id — every action needs an id that is unique in the plan", ErrNotActionable, i, a.GetTargetNodeId())
		}
		if j, dup := seen[a.GetId()]; dup {
			return fmt.Errorf("%w: action[%d] and action[%d] share the id %q (nodes %s, %s) — action ids must be unique in the plan, because config paths and record ids come from them",
				ErrNotActionable, j, i, a.GetId(), p.GetActions()[j].GetTargetNodeId(), a.GetTargetNodeId())
		}
		seen[a.GetId()] = i
	}
	for i, a := range p.GetActions() {
		where := fmt.Sprintf("action[%d] id=%q", i, a.GetId())
		if a.GetTargetNodeId() == "" {
			// 생성기는 조치의 노드를 플레이북 `hosts` 목록에 적는다. 빈 값이면 빈 항목이 들어가
			// 어디에도 닿지 않는 play가 나오는데, 그것은 실패가 아니라 **아무 일도 없음**으로 보인다.
			return fmt.Errorf("%w: %s has no target_node_id", ErrNotActionable, where)
		}
		if a.GetKind() == provisioningv1.RemediationKind_REMEDIATION_KIND_UNSPECIFIED {
			// 생성기는 분기할 수 없어 「config로는 넣을 수 없는 조치」라고 적은 조각을 낸다.
			// 그것은 사실이 아니다 — 계획이 무엇을 할지 **말하지 않은** 것이다. 도구가 계획을
			// 대신 추측하지 않으므로, 거짓을 적은 산출물을 내느니 여기서 막는다(§2.5).
			return fmt.Errorf("%w: %s (node=%s) has kind=UNSPECIFIED, so there is nothing to generate",
				ErrNotActionable, where, a.GetTargetNodeId())
		}
		// 소스 근거만 있는 조치는 코드·빌드를 고치는 조치에서만 받는다. 다른 종류는 노드의 런타임 자산을
		// 바꾸므로 그 자산을 관측한 근거가 있어야 한다 — 경고로 넘기면 런타임을 본 적 없는 변경이 승인된다.
		if SourceOnly(a) && !sourceOnlyKindAllowed(a.GetKind()) {
			return fmt.Errorf("%w: %s (node=%s) is based only on source evidence, but kind=%s changes the runtime — it needs runtime evidence (finding_id / evidence_sources). Source evidence alone is accepted only for APP_RECONFIG and REBUILD",
				ErrNotActionable, where, a.GetTargetNodeId(), a.GetKind())
		}
		// 가이드의 모양(카탈로그 없이 볼 수 있는 것). 틀린 가이드에 승인하면 무엇을 승인했는지 말할 수 없다.
		if err := guideShape(a); err != nil {
			return fmt.Errorf("%w: %s (node=%s): %v", ErrNotActionable, where, a.GetTargetNodeId(), err)
		}
	}
	return nil
}

// TraceabilityWarnings — 이 계획을 무엇에서 뽑았는지 나중에 되짚을 수 있는가(§1.2 재현).
//
// ★ Executable이 아니다 — 이 값들이 비어도 계획은 그대로 실행된다. 다만 실행하고 나면
// append-only 이력에 **무엇을 근거로 한 조치였는지**가 남지 않는다. 되짚을 수 없다는 사실은
// 되짚어야 할 때가 되어서야 드러나므로, 그전에 알린다(§2.6 — 빠진 것을 알리지 않은 채 두지 않는다).
func TraceabilityWarnings(p *provisioningv1.FinalizedPlan) []string {
	var out []string
	if p.GetId() == "" {
		out = append(out, "the plan has no id — provisioning records point back with plan_id, so this run cannot be tied to the plan that caused it.")
	}
	// 스냅샷 참조는 **조치마다** 본다. 조치에 근거(evidence_sources)가 있으면 그것이 참조이고, 없으면
	// 계획 단위 derived_from_snapshot_id가 호환 경로다. 둘 다 없는 조치만 알린다. 참조의 모양이
	// 맞는지·찾히는지는 ResolveAction이 따로 알린다 — 여기는 「있는가」만 본다.
	if p.GetDerivedFromSnapshotId() == "" {
		for _, a := range p.GetActions() {
			// 소스 근거가 있는 조치는 그것이 근거다(스냅샷이 아니라 저장된 변환 결과를 가리킨다).
			if len(a.GetEvidenceSources()) == 0 && len(a.GetSourceEvidence()) == 0 {
				out = append(out, fmt.Sprintf("action %s (node=%s): no evidence_sources and the plan has no derived_from_snapshot_id — nothing says which snapshot state it was derived from (§1.2).",
					a.GetId(), a.GetTargetNodeId()))
			}
		}
	}
	if p.GetRulesetVersion() == "" {
		out = append(out, "the plan has no ruleset_version — it cannot be regenerated and compared against what was run (§1.2).")
	}
	if p.GetFinalizedAt() == nil {
		out = append(out, "the plan has no finalized_at — it claims to be FINALIZED but not when.")
	}
	for _, a := range p.GetActions() {
		// 소스 근거만 있는 조치는 finding이 없는 것이 맞다 — 가짜 finding을 만들지 않는 꼴이다.
		if a.GetFindingId() == "" && !SourceOnly(a) {
			out = append(out, fmt.Sprintf("action %s (node=%s): no finding_id — the action names no observed asset as its basis (§2.4).",
				a.GetId(), a.GetTargetNodeId()))
		}
	}
	return out
}

// AutomationLevelWarnings — 위임 수준을 계획이 말하지 않은 조치.
//
// 말하지 않으면 실행 수준이 `--level`에서 온다. 그 플래그는 **승인 서명 밖에 있다**(서명은 계획을
// 덮지 계획을 부르는 명령줄을 덮지 않는다). 그래서 승인자가 서명한 것과 실제 실행 수준이 갈릴 수
// 있는데, 계획이 값을 적으면 그 자리가 닫힌다. LevelFor가 조치의 값을 먼저 보는 이유가 여기 있다.
//
// 하드 블록은 하지 않는다: 수준을 명령줄에서 정하는 것이 정당한 경로인 자리가 있다(한 노드를 그
// 자리에서 시험하는 경우). 다만 그 계획은 **위임 수준을 스스로 말하지 않은 계획**이므로 빈칸으로 센다.
func AutomationLevelWarnings(p *provisioningv1.FinalizedPlan) []string {
	var out []string
	for _, a := range p.GetActions() {
		if a.GetAutomationLevel() != provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_UNSPECIFIED {
			continue
		}
		out = append(out, fmt.Sprintf(
			"action %s (node=%s): automation_level is unset, so the level comes from --level, which the approval signature does not cover. Name the level in the plan (§4.3 per-asset).",
			a.GetId(), a.GetTargetNodeId()))
	}
	return out
}

// 아래 경고 넷은 **플레이북이 실제로 배치하는 조각**을 읽는다(placedConfigs·ActionConfig). 그래서 조각을
// 놓지 않는 L1 조치에는 나오지 않고, 계획이 직접 적은 조각은 적힌 대로 판정한다.
//
// level은 조치가 automation_level을 말하지 않을 때의 기본값이다(LevelFor). level을 받지 않는 이름은
// 기본값을 CLI와 같은 L2로 둔다.

const defaultLevel = provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_L2_STAGE_INSTALL

// TargetAlgorithmWarnings — TargetAlgorithmWarningsAt을 기본 수준 L2로 부른다.
func TargetAlgorithmWarnings(p *provisioningv1.FinalizedPlan) []string {
	return TargetAlgorithmWarningsAt(p, defaultLevel)
}

// TargetAlgorithmWarningsAt — 배치해도 목표 알고리즘의 그룹이 켜지지 않는 조각.
//
// 조각 안의 주석은 열어봐야 보이므로 여기서 크게 알린다. 서명 알고리즘(ML-DSA)이 목표일 때는
// **문구가 다르다**: 서명은 그룹으로 협상하지 않아 적을 그룹이 아예 없으므로, 손으로 적으라고 하면
// 틀린 말이 된다. 하드 블록은 하지 않는다: 사람이 그룹을 손으로 적는 것이 정당한 경로다.
//
// 그룹 줄이 **없을 때**는 그 줄이 필요한지로 가른다(실측):
//   - OpenSSL: 3.0.13은 oqsprovider를 켜도 Groups가 없으면 하이브리드를 제안하지 않는다. 3.5.9는 기본으로
//     제안한다. 계획은 노드의 판을 말하지 않으므로 어느 쪽인지 알 수 없다 → 알린다.
//
// JCA는 그룹 줄로 판정하지 않는다(jcaGap).
func TargetAlgorithmWarningsAt(p *provisioningv1.FinalizedPlan, level provisioningv1.DeployAutomationLevel) []string {
	var out []string
	for _, a := range placedConfigs(p.GetActions(), level) {
		why := ""
		if isJCA(a) {
			why = jcaGap(a, level)
		} else {
			why = groupsGap(a)
		}
		if why != "" {
			out = append(out, fmt.Sprintf("action %s (node=%s): %s", a.GetId(), a.GetTargetNodeId(), why))
		}
	}
	return out
}

// groupsGap — 이 OpenSSL 조치의 조각이 목표 그룹을 켜지 못하는 이유. 켜거나, 켤 필요가 없으면 "".
func groupsGap(a *provisioningv1.RemediationAction) string {
	target := a.GetTargetAlgorithm()
	alg, ok := registry.MatchPQC(target)
	signature := ok && alg.Kind == registry.KindSignature

	if isGenerated(a) {
		switch {
		case hybridGroup(target) != "":
			return ""
		case target == "":
			return "target_algorithm is unset, so the fragment ships with its Groups line commented out and **deploying it enables nothing**. Name the target, or put the group in by hand."
		case signature:
			// ★ 여기서 "그룹을 손으로 적으라"고 하면 **틀린 말**이다. 서명은 그룹으로 협상하지
			// 않아서 적을 그룹이 아예 없다. config 조각으로 서명을 바꿀 수 없다는 것이 사실이다.
			return fmt.Sprintf("target_algorithm %q is a signature algorithm, which is not negotiated as a TLS group — this config fragment cannot deliver it. The Groups line stays commented out on purpose; the signature change belongs to the certificate and its issuance, not here.", target)
		default:
			return fmt.Sprintf("target_algorithm %q does not resolve to a hybrid KEM group, so the fragment ships with its Groups line commented out and **deploying it enables nothing**. Put the group in by hand before deploying.", target)
		}
	}

	// 계획이 직접 적은 조각 — 적힌 내용으로 판정한다.
	if signature {
		return fmt.Sprintf("target_algorithm %q is a signature algorithm, which is not negotiated as a TLS group — no Groups line in the plan's config_artifact can deliver it. The signature change belongs to the certificate and its issuance, not here.", target)
	}
	wanted := "a PQC group"
	if ok {
		wanted = "a group for the target (" + alg.Family + ")"
	}
	switch st, value := readGroups(ActionConfig(a), target); st {
	case groupsPQC:
		return ""
	case groupsCommented:
		return fmt.Sprintf("the Groups line in the plan's config_artifact is commented out, so **deploying the fragment does not enable %s**. Uncomment it with the group filled in.", wanted)
	case groupsOther:
		return fmt.Sprintf("the Groups line in the plan's config_artifact (%q) does not name %s, so **deploying the fragment does not enable one**.", value, wanted)
	}
	return "the plan's config_artifact has no Groups line. OpenSSL 3.5 and later offer X25519MLKEM768 by default, but earlier versions offer no provider group unless Groups names it, and the plan does not say which version the node runs. Add the Groups line, or pass --allow-incomplete if the group is set elsewhere."
}

// jcaGap — 이 JCA 조치가 목표를 이루지 못하는 이유. 없으면 "".
//
// java.security의 jdk.tls.namedGroups는 JDK의 TLS도 BCJSSE도 읽지 않는다(실측: Temurin 8~25, BouncyCastle 1.85).
// 그래서 그 줄이 있는지, 주석인지, 무엇을 적었는지로 판정하지 않는다.
//   - config-only: 그룹을 켤 수단이 조각에 없다 → 언제나 알린다.
//   - provider 주입: 조각이 할 일은 provider 등록이고 그 요건은 ProviderClassWarnings가 본다. 여기서는 목표만 본다.
func jcaGap(a *provisioningv1.RemediationAction, level provisioningv1.DeployAutomationLevel) string {
	target := a.GetTargetAlgorithm()
	if alg, ok := registry.MatchPQC(target); ok && alg.Kind == registry.KindSignature {
		return fmt.Sprintf("target_algorithm %q is a signature algorithm, which is not negotiated as a TLS group — this config fragment cannot deliver it. The signature change belongs to the certificate and its issuance, not here.", target)
	}
	if !isInject(a) {
		why := "a JCA config-only action **does not enable a hybrid group**: the JDK's own TLS and Bouncy Castle's (BCJSSE) take jdk.tls.namedGroups from a system property, not from java.security. If the node's TLS already offers a hybrid group by default, drop this action; otherwise plan a JDK upgrade or a proxy. Do not add the property as a JVM option to get the group: a JDK that does not have it then offers fewer groups, or fails to start TLS."
		if h := a.GetActivation(); activatesAt(LevelFor(a, level)) && h.GetPre()+h.GetActivate()+h.GetRestart() != "" {
			why += " At L3 the plan's hooks still run, for a fragment that turns no hybrid group on."
		}
		return why
	}
	if !isGenerated(a) || hybridGroup(target) != "" {
		return ""
	}
	if target == "" {
		return "target_algorithm is unset, so the plan does not say what this provider is for. Name the target."
	}
	return fmt.Sprintf("target_algorithm %q does not resolve to a KEM the tool knows a hybrid group for, so the plan does not say clearly what this provider is for. Check the name, or pass --allow-incomplete if it is meant.", target)
}

// ProviderSlotWarnings — ProviderSlotWarningsAt을 기본 수준 L2로 부른다.
func ProviderSlotWarnings(p *provisioningv1.FinalizedPlan) []string {
	return ProviderSlotWarningsAt(p, defaultLevel)
}

// ProviderSlotWarningsAt — provider 주입은 java.security의 **한 자리를 대체**한다. 조각 안 주석은
// 열어봐야 보이므로, 무엇이 밀려나는지 여기서 크게 알린다(§2.6 — 유실을 알리지 않은 채 두지 않는다).
// 자리 번호는 배치될 조각에 적힌 것을 쓴다.
func ProviderSlotWarningsAt(p *provisioningv1.FinalizedPlan, level provisioningv1.DeployAutomationLevel) []string {
	var out []string
	for _, a := range placedInjections(p, level) {
		regs, _, _ := registrations(ActionConfig(a))
		var what string
		switch {
		case len(regs) == 0:
			continue // JDK가 읽을 등록이 없다 — ProviderClassWarnings가 알린다
		case len(regs) > 1:
			what = slotLines(regs) + " **take over those slots** — whatever the target has there now drops off the list unless one of these lines registers it again. Compare them with the target's java.security first."
		default:
			usual := ""
			if regs[0].slot == "2" {
				usual = " (usually SunRsaSign on JDK defaults)"
			}
			what = fmt.Sprintf("`security.provider.%[1]s` **takes over slot %[1]s** — whatever was provider %[1]s%[2]s drops off the list. Its services do not necessarily all move to the new provider: for each algorithm and service type the JVM selects among the providers that are left, and there may be none. To avoid displacing it, renumber the entries below in the target's java.security first, then add this.", regs[0].slot, usual)
		}
		// 2번은 JDK 기본값에서 SunRsaSign의 자리다. JAR이 없어 클래스를 못 찾으면 그 자리가 비고 RSA가 사라진다.
		if slices.ContainsFunc(regs, func(r registration) bool { return r.slot == "2" }) && !registers(regs, "SunRsaSign", "sun.security.rsa.SunRsaSign") {
			what += " If the JVM cannot find the class for slot 2 (its JAR is not on the class path), nothing fills the slot: with the default provider list of the Temurin builds we measured from 17 on (17.0.19, 21.0.13, 24.0.2, 25.0.5), no provider was left to generate RSA keys."
		}
		out = append(out, fmt.Sprintf("action %s (node=%s): %s", a.GetId(), a.GetTargetNodeId(), what))
	}
	return out
}

const (
	bcClass     = "org.bouncycastle.jce.provider.BouncyCastleProvider"
	bcFipsClass = "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider"
	bcJsseClass = "org.bouncycastle.jsse.provider.BouncyCastleJsseProvider"
)

// ProviderTLSNotices — ProviderTLSNoticesAt을 기본 수준 L2로 부른다.
func ProviderTLSNotices(p *provisioningv1.FinalizedPlan) []string {
	return ProviderTLSNoticesAt(p, defaultLevel)
}

// ProviderTLSNoticesAt — provider 주입이 TLS에 대해 **말해 주지 않는 것**. 빈칸이 아니라 안내라서 불완전으로
// 세지 않는다. 조각은 등록을 지정할 뿐이고, 노드에 실제로 등록되는지, 무엇이 협상되는지는 여기서 알 수 없다.
//
// BCJSSE만 지정하고 BC가 없으면 따로 알린다. 실측에서 BCJSSE는 BC 없이 기본 SSLContext를 만들지 못했고, JDK가
// 오류 없이 SunJSSE로 넘어갔다. 대상 JVM에 BC가 이미 있으면 문제가 없는데 그것은 모르므로 확인하라고만 한다.
// BC가 BCJSSE보다 뒤에 있어도 됐으므로 순서는 보지 않는다. BouncyCastlePQCProvider는 BC를 대신하지 못했다.
func ProviderTLSNoticesAt(p *provisioningv1.FinalizedPlan, level provisioningv1.DeployAutomationLevel) []string {
	var out []string
	for _, a := range placedInjections(p, level) {
		regs, _, _ := registrations(ActionConfig(a))
		if !slices.ContainsFunc(regs, func(r registration) bool { return !r.placeholder() }) {
			continue // 지정한 등록이 없다 — ProviderClassWarnings가 알린다
		}
		say := func(what string) {
			out = append(out, fmt.Sprintf("action %s (node=%s): %s", a.GetId(), a.GetTargetNodeId(), what))
		}
		say("the fragment specifies a provider registration. It **does not change the groups the JDK's own TLS (SunJSSE) offers**; only a TLS provider that takes its place, such as BCJSSE, brings its own. Offering a hybrid group is not yet negotiating one: check the connections themselves.")
		if registers(regs, bcJsseClass) && !registers(regs, bcClass, bcFipsClass) {
			say("the fragment specifies BCJSSE but not the Bouncy Castle provider (BC). **Check whether the target JVM already registers BC.** In our measurements (Bouncy Castle 1.85, Temurin 8 to 25), BCJSSE without BC left the default TLS on the JDK's own (SunJSSE), and the application saw no error.")
		}
	}
	return out
}

// ProviderClassWarnings — ProviderClassWarningsAt을 기본 수준 L2로 부른다.
func ProviderClassWarnings(p *provisioningv1.FinalizedPlan) []string {
	return ProviderClassWarningsAt(p, defaultLevel)
}

// ProviderClassWarningsAt — JCA provider 주입인데 배치될 java.security 조각이 provider를 등록하지 못하는
// 조치: 클래스 이름이 **placeholder**이거나, 등록 줄이 없거나, 빈 자리가 남아 그 뒤가 끊긴다.
//
// ★ 이것은 Executable(거버넌스 게이트)이 **아니다** — 계획은 유효하고 플레이북도 정상 생성된다.
// placeholder는 의도된 정직 경로다(FQCN을 추측하지 않고 사람이 채운다 — jca.go). 다만 산출물이
// 그대로는 불완전하므로, 도구가 알리지 않고 통과시키지 않도록 호출부(pqcota-provision)가 이걸 stderr에
// 크게 알린다(§2.5 — 불명을 삼키지 않는다). 하드 블록은 "생성→사람이 FQCN 기입→적용"이라는
// 정당한 워크플로를 막으므로 하지 않는다. OpenSSL은 모듈 경로만 있으면 되어 FQCN이 필요 없다.
func ProviderClassWarningsAt(p *provisioningv1.FinalizedPlan, level provisioningv1.DeployAutomationLevel) []string {
	var out []string
	for _, a := range placedInjections(p, level) {
		regs, unread, blank := registrations(ActionConfig(a))
		var whys []string
		switch {
		case blank != "":
			// 빈 자리 하나가 그 뒤를 모두 끊는다. 다른 자리에 등록이 있어도 알린다.
			why := fmt.Sprintf("`security.provider.%[1]s` in the plan's config_artifact ends up empty. The JDK stops reading its provider list at an empty slot, so **no provider from slot %[1]s on is registered**", blank)
			if len(unread) > 0 {
				why += ", including the ones this fragment names in " + slotLines(unread)
			}
			whys = append(whys, why+". Give the slot a class name, or remove the empty line.")
		case len(regs) == 0:
			whys = append(whys, "the plan's config_artifact has no active security.provider.<n> line, so **deploying the fragment registers no provider**. Add the line, or pass --allow-incomplete if the provider is registered elsewhere.")
		}
		for _, r := range slices.Concat(regs, unread) {
			if !r.placeholder() {
				continue
			}
			why := "provider_class is unset — the java.security fragment will contain a placeholder. Put the FQCN in the plan's provider_class, or replace the class name in the fragment before deploying."
			if !isGenerated(a) {
				why = fmt.Sprintf("`security.provider.%s` in the plan's config_artifact still holds a placeholder (%s) instead of a class name. Replace it with the FQCN before deploying.", r.slot, r.class)
			}
			whys = append(whys, why)
			break
		}
		for _, why := range whys {
			out = append(out, fmt.Sprintf("action %s (node=%s, provider=%q): %s",
				a.GetId(), a.GetTargetNodeId(), a.GetProviderChoice(), why))
		}
	}
	return out
}

// placedInjections — 조각이 배치되는 JCA provider 주입 조치.
func placedInjections(p *provisioningv1.FinalizedPlan, level provisioningv1.DeployAutomationLevel) []*provisioningv1.RemediationAction {
	var out []*provisioningv1.RemediationAction
	for _, a := range placedConfigs(p.GetActions(), level) {
		if isJCA(a) && isInject(a) {
			out = append(out, a)
		}
	}
	return out
}
