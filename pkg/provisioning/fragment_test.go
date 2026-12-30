// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning_test

// 경고 넷이 **플레이북에 실제로 들어가는 조각**을 보고 판정하는가.
//
// 전에는 경고가 언제나 도구가 만든 조각을 가정했다. 그래서 계획이 직접 적은 조각에 없는 문제를
// 알리고(security.provider.3인데 2번 자리 경고), 있는 문제를 놓쳤다(Groups가 주석인데 조용함).

import (
	"strings"
	"testing"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	provisioningv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/provisioning/v1"
	"github.com/randyinthedev-hash/pqcota-provisioning/pkg/provisioning"
)

const (
	fOSSL   = commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL
	fJCA    = commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA
	fInject = provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT
	fConfig = provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY
	fL0     = provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_UNSPECIFIED
	fL1     = provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_L1_STAGE_ONLY
	fL2     = provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_L2_STAGE_INSTALL
	fL3     = provisioningv1.DeployAutomationLevel_DEPLOY_AUTOMATION_LEVEL_L3_FULL_AUTO
	mlkem   = "ML-KEM (FIPS 203)"
)

func fragAction(id string, rt commonv1.CryptoRuntime, kind provisioningv1.RemediationKind, target, artifact string) *provisioningv1.RemediationAction {
	a := action(rt, kind, target, map[commonv1.CryptoRuntime]string{fOSSL: "oqsprovider", fJCA: "BC"}[rt])
	a.Id, a.TargetNodeId, a.ConfigArtifact, a.AutomationLevel = id, "n1", artifact, fL2
	return a
}

func planOf(as ...*provisioningv1.RemediationAction) *provisioningv1.FinalizedPlan {
	return &provisioningv1.FinalizedPlan{Actions: as}
}

// 직접 쓴 조각의 그룹 줄: 켜는 경우, 주석인 경우, 없는 경우, 다른 그룹인 경우. want가 ""면 경고가 없어야 한다.
func TestGroupsAreJudgedByThePlacedFragment(t *testing.T) {
	const reg = "security.provider.3=com.acme.P\n"
	for _, tc := range []struct {
		name     string
		rt       commonv1.CryptoRuntime
		kind     provisioningv1.RemediationKind
		target   string
		artifact string
		want     string
	}{
		{"OpenSSL 켬, 목표 없음", fOSSL, fConfig, "", "[s]\nGroups = X25519MLKEM768:x25519\n", ""},
		{"OpenSSL 켬, 목표 있음", fOSSL, fInject, mlkem, "[s]\nGroups = X25519MLKEM768:x25519\n", ""},
		{"OpenSSL 뒤 주석·소문자 키", fOSSL, fConfig, "", "[s]\n  groups=SecP256r1MLKEM768 # note\n", ""},
		{"OpenSSL 옛 이름 Curves", fOSSL, fConfig, mlkem, "Curves = X25519MLKEM768\n", ""},
		{"OpenSSL 3.5 선택 표기", fOSSL, fConfig, mlkem, "Groups = ?*X25519MLKEM768 / x25519\n", ""},
		{"OpenSSL 3.5 DEFAULT", fOSSL, fConfig, mlkem, "Groups = DEFAULT\n", ""},
		{"OpenSSL 이어쓰기", fOSSL, fConfig, mlkem, "Groups = \\\nX25519MLKEM768:x25519\n", ""},
		{"OpenSSL 도구가 모르는 목표에 손으로 적음", fOSSL, fConfig, "HQC", "Groups = x25519_hqc128\n", ""},
		{"OpenSSL 주석, 목표 없음", fOSSL, fConfig, "", "[s]\n# Groups = X25519MLKEM768\n", "commented out"},
		{"OpenSSL 주석, 목표 있음", fOSSL, fInject, mlkem, "[s]\n#Groups = X25519MLKEM768\n", "commented out"},
		{"OpenSSL 없음, 목표 없음", fOSSL, fInject, "", "[p]\nactivate = 1\n", "has no Groups line"},
		{"OpenSSL 없음, 목표 있음", fOSSL, fConfig, mlkem, "[p]\nactivate = 1\n", "has no Groups line"},
		{"OpenSSL 고전 그룹만", fOSSL, fConfig, mlkem, "Groups = x25519:secp256r1\n", "does not name"},
		{"OpenSSL 빈 값", fOSSL, fConfig, mlkem, "Groups =\n", "does not name"},
		{"OpenSSL 목록에서 뺌", fOSSL, fConfig, mlkem, "Groups = x25519:-X25519MLKEM768\n", "does not name"},
		// 3.5.9에서 잰 제안 목록과 같은 판정이어야 한다.
		{"DEFAULT에서 목표 그룹을 뺌", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-X25519MLKEM768\n", "does not name"},
		{"DEFAULT에서 뺌, 목표 없음", fOSSL, fConfig, "", "Groups = DEFAULT:-X25519MLKEM768\n", "does not name"},
		{"뺄 때 대소문자를 가리지 않는다", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-x25519mlkem768\n", "does not name"},
		{"제외와 다른 접두가 함께", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-?X25519MLKEM768\n", "does not name"},
		{"제외와 다른 접두가 함께, 순서 바뀜", fOSSL, fConfig, mlkem, "Groups = DEFAULT / ?-X25519MLKEM768\n", "does not name"},
		{"두 번 더했어도 한 번에 빠진다", fOSSL, fConfig, mlkem, "Groups = DEFAULT:X25519MLKEM768:-X25519MLKEM768\n", "does not name"},
		{"적은 그룹을 뒤에서 뺌", fOSSL, fConfig, mlkem, "Groups = X25519MLKEM768:x25519:-X25519MLKEM768\n", "does not name"},
		{"뺀 뒤 다시 더함", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-X25519MLKEM768:X25519MLKEM768\n", ""},
		{"뺀 뒤 접두를 붙여 다시 더함", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-X25519MLKEM768:?*X25519MLKEM768\n", ""},
		{"뺀 뒤 DEFAULT로 다시 더함", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-X25519MLKEM768:DEFAULT\n", ""},
		{"빼고 다른 ML-KEM 그룹을 더함", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-X25519MLKEM768:SecP256r1MLKEM768\n", ""},
		{"앞에서 빼도 뒤의 DEFAULT가 더한다", fOSSL, fConfig, mlkem, "Groups = -X25519MLKEM768:DEFAULT\n", ""},
		{"소문자 default", fOSSL, fConfig, mlkem, "Groups = default\n", ""},
		{"-DEFAULT는 빼지 않는다", fOSSL, fConfig, mlkem, "Groups = DEFAULT:-DEFAULT\n", ""},
		{"쉼표 목록은 OpenSSL이 줄째 무시한다", fOSSL, fConfig, mlkem, "Groups = X25519MLKEM768,x25519\n", "does not name"},
		{"OpenSSL 다른 계열", fOSSL, fConfig, mlkem, "Groups = x25519_kyber768\n", "does not name"},
		{"OpenSSL 같은 섹션은 마지막 값", fOSSL, fConfig, mlkem, "Groups = X25519MLKEM768\nGroups = x25519\n", "does not name"},
		{"서명 목표는 그룹이 있어도 그룹으로 이뤄지지 않는다", fOSSL, fConfig, "ML-DSA", "Groups = X25519MLKEM768\n", "signature algorithm"},

		{"JCA 켬", fJCA, fConfig, "", "jdk.tls.namedGroups=X25519MLKEM768,x25519\n", ""},
		{"JCA 콜론 구분자", fJCA, fConfig, mlkem, "jdk.tls.namedGroups : X25519MLKEM768\n", ""},
		{"JCA 주석", fJCA, fInject, mlkem, reg + "! jdk.tls.namedGroups=X25519MLKEM768\n", "commented out"},
		{"JCA 고전 그룹만", fJCA, fConfig, mlkem, "jdk.tls.namedGroups=x25519\n", "does not name"},
		// java.security의 이 줄은 JDK의 TLS가 읽지 않으므로 provider 주입에서는 필수가 아니다.
		{"JCA 주입에 없음, 목표 없음", fJCA, fInject, "", reg, ""},
		{"JCA 주입에 없음, 목표 있음", fJCA, fInject, mlkem, reg, ""},
		{"JCA config-only에 없음", fJCA, fConfig, mlkem, "keystore.type=pkcs12\n", "enables nothing"},

		// 도구가 만든 조각 — 판정이 전과 같다.
		{"생성 OpenSSL KEM", fOSSL, fInject, mlkem, "", ""},
		{"생성 JCA KEM", fJCA, fInject, mlkem, "", ""},
		{"생성 목표 없음", fOSSL, fConfig, "", "", "target_algorithm is unset"},
		{"생성 JCA 목표 없음", fJCA, fInject, "", "", "target_algorithm is unset"},
		{"생성 서명", fOSSL, fConfig, "ML-DSA", "", "stays commented out on purpose"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fragAction("a1", tc.rt, tc.kind, tc.target, tc.artifact)
			check := func(w []string) {
				t.Helper()
				if tc.want == "" && len(w) != 0 {
					t.Errorf("경고가 없어야 한다: %v", w)
				}
				if tc.want != "" && (len(w) != 1 || !strings.Contains(w[0], tc.want)) {
					t.Errorf("%q가 든 경고 하나여야 한다: %v", tc.want, w)
				}
			}
			check(provisioning.TargetAlgorithmWarningsAt(planOf(a), fL2))
			if tc.artifact == "" { // FillPlan이 채운 조각은 직접 쓴 것이 아니다 — 같은 판정이어야 한다
				a.ConfigArtifact = provisioning.Render(a)
				check(provisioning.TargetAlgorithmWarningsAt(planOf(a), fL2))
			}
			a.AutomationLevel = fL1
			if w := provisioning.TargetAlgorithmWarningsAt(planOf(a), fL2); len(w) != 0 {
				t.Errorf("L1은 조각을 놓지 않는다: %v", w)
			}
		})
	}
}

// 자리 경고는 조각에 적힌 번호를, 클래스 경고는 조각에 적힌 클래스를 본다.
func TestProviderWarningsReadThePlacedFragment(t *testing.T) {
	for _, tc := range []struct {
		name, choice, class, artifact string
		slot, blank                   string // 각 경고에 있어야 하는 말. ""면 경고가 없어야 한다.
	}{
		{"3번 자리", "BC", "", "security.provider.3=org.bouncycastle.jce.provider.BouncyCastleProvider", "takes over slot 3", ""},
		{"여러 자리", "BC", "", "security.provider.2=com.acme.P\nsecurity.provider.3=SunRsaSign\n", "`security.provider.2`, `security.provider.3` **take over", ""},
		{"주석은 등록이 아니다", "BC", "", "#security.provider.2=com.acme.P\n", "", "registers no provider"},
		{"등록 줄이 없다", "BC", "", "jdk.tls.namedGroups=X25519MLKEM768\n", "", "registers no provider"},
		{"같은 자리를 빈 값으로 덮음", "BC", "", "security.provider.3=com.acme.P\nsecurity.provider.3=\n", "", "`security.provider.3` in the plan's config_artifact ends up empty"},
		{"빈 값을 클래스로 덮음", "BC", "", "security.provider.3=\nsecurity.provider.3=com.acme.P\n", "takes over slot 3", ""},
		{"빈 자리 앞에 등록", "BC", "", "security.provider.3=com.acme.P\nsecurity.provider.2=com.acme.Q\nsecurity.provider.3=\n", "takes over slot 2", "slot 3 on is registered**. Give"},
		{"빈 자리 뒤에 등록", "BC", "", "security.provider.3=\nsecurity.provider.5=com.acme.P\n", "", "slot 3 on is registered**, including the ones this fragment names in `security.provider.5`"},
		{"빈 자리 앞뒤에 등록", "BC", "", "security.provider.5=com.acme.P\nsecurity.provider.3=\nsecurity.provider.2=com.acme.Q\n", "takes over slot 2", "names in `security.provider.5`"},
		{"빈 자리 둘은 번호로 비교한다", "BC", "", "security.provider.10=\nsecurity.provider.9=\nsecurity.provider.8=com.acme.P\n", "takes over slot 8", "no provider from slot 9 on"},
		{"빈 자리 둘, 낮은 번호가 먼저 적힘", "BC", "", "security.provider.9=\nsecurity.provider.10=\n", "", "no provider from slot 9 on"},
		{"앞뒤에 등록, 빈 자리를 끝에 다시 채움", "BC", "", "security.provider.2=com.acme.Q\nsecurity.provider.3=\nsecurity.provider.5=com.acme.P\nsecurity.provider.3=com.acme.R\n", "`security.provider.2`, `security.provider.3`, `security.provider.5` **take over", ""},
		{"앞뒤에 등록, 채운 자리를 끝에 비움", "BC", "", "security.provider.2=com.acme.Q\nsecurity.provider.3=com.acme.R\nsecurity.provider.5=com.acme.P\nsecurity.provider.3=\n", "takes over slot 2", "no provider from slot 3 on"},
		{"placeholder를 클래스로 덮음", "BC", "", "security.provider.3=<acme>\nsecurity.provider.3=com.acme.P\n", "takes over slot 3", ""},
		{"모르는 이름이지만 조각에 클래스가 있다", "acme", "", "security.provider.4=com.acme.P\n", "takes over slot 4", ""},
		{"아는 이름이지만 조각은 placeholder", "BC", "", "security.provider.4=<acme: check>\n", "takes over slot 4", "still holds a placeholder"},
		{"클래스를 적었지만 조각은 placeholder", "acme", "com.acme.P", "security.provider.4=<acme: check>\n", "takes over slot 4", "still holds a placeholder"},
		{"생성, 아는 이름", "BC", "", "", "takes over slot 2** — whatever was provider 2 (usually SunRsaSign", ""},
		{"생성, 모르는 이름", "acme", "", "", "takes over slot 2", "provider_class is unset"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fragAction("a1", fJCA, fInject, mlkem, tc.artifact)
			a.ProviderChoice, a.ProviderClass = tc.choice, tc.class
			for _, c := range []struct {
				label, want string
				f           func(*provisioningv1.FinalizedPlan, provisioningv1.DeployAutomationLevel) []string
			}{
				{"자리", tc.slot, provisioning.ProviderSlotWarningsAt},
				{"클래스", tc.blank, provisioning.ProviderClassWarningsAt},
			} {
				a.AutomationLevel = fL2
				w := c.f(planOf(a), fL2)
				if c.want == "" && len(w) != 0 {
					t.Errorf("%s 경고가 없어야 한다: %v", c.label, w)
				}
				if c.want != "" && (len(w) != 1 || !strings.Contains(w[0], c.want)) {
					t.Errorf("%s 경고에 %q가 있어야 한다: %v", c.label, c.want, w)
				}
				a.AutomationLevel = fL1
				if w := c.f(planOf(a), fL2); len(w) != 0 {
					t.Errorf("L1은 조각을 놓지 않는다(%s): %v", c.label, w)
				}
			}
		})
	}
}

// 빈 자리와 placeholder가 함께 있으면 둘 다 알린다. 하나를 고친 뒤에야 다른 하나를 알게 해서는 안 된다.
func TestBlankSlotDoesNotHideAPlaceholder(t *testing.T) {
	for _, slot := range []string{"2", "5"} { // 빈 자리의 앞과 뒤
		a := fragAction("a1", fJCA, fInject, mlkem, "security.provider.3=\nsecurity.provider."+slot+"=<acme: check>\n")
		w := strings.Join(provisioning.ProviderClassWarningsAt(planOf(a), fL2), "\n")
		if strings.Count(w, "action a1") != 2 || !strings.Contains(w, "ends up empty") || !strings.Contains(w, "still holds a placeholder") {
			t.Errorf("%s번이 placeholder: 경고 둘이어야 한다:\n%s", slot, w)
		}
	}
}

// 한 계획에 L1과 L2 이상이 섞이면 경고도 조치마다 갈린다. 플레이북에 놓인 조각과 경고 대상이 같아야 한다.
func TestWarningsFollowEachActionsLevel(t *testing.T) {
	mk := func(id, slot string, l provisioningv1.DeployAutomationLevel) *provisioningv1.RemediationAction {
		a := fragAction(id, fJCA, fInject, "", "security.provider."+slot+"=<fill>\n# jdk.tls.namedGroups=\n")
		a.AutomationLevel = l
		return a
	}
	all := func(p *provisioningv1.FinalizedPlan, l provisioningv1.DeployAutomationLevel) map[string][]string {
		return map[string][]string{
			"slot": provisioning.ProviderSlotWarningsAt(p, l), "class": provisioning.ProviderClassWarningsAt(p, l),
			"groups": provisioning.TargetAlgorithmWarningsAt(p, l), "conflict": provisioning.ConfigConflictWarningsAt(p, l),
		}
	}

	// 같은 노드에 L1 하나와 L2 하나: 조각은 L2 것만 놓이므로 충돌이 아니고, 나머지 경고도 L2 조치 하나뿐이다.
	mixed := planOf(mk("staged", "7", fL1), mk("placed", "8", fL2))
	pb := provisioning.GenerateProvisioningPlaybook(mixed, fL2)
	if strings.Contains(pb, "security.provider.7") || !strings.Contains(pb, "security.provider.8") {
		t.Fatalf("전제가 틀렸다 — L2 조치의 조각만 놓여야 한다:\n%s", pb)
	}
	for k, w := range all(mixed, fL2) {
		if k == "conflict" {
			if len(w) != 0 {
				t.Errorf("L1 조각은 놓이지 않아 충돌하지 않는다: %v", w)
			}
			continue
		}
		if len(w) != 1 || !strings.Contains(w[0], "action placed ") {
			t.Errorf("%s: L2 조치 하나만 알려야 한다: %v", k, w)
		}
	}

	// 수준을 말하지 않은 조치는 기본값을 따른다. 둘 다 놓이면 충돌이다.
	unset := planOf(mk("a", "7", fL0), mk("b", "8", fL3))
	for k, w := range all(unset, fL1) {
		if want := map[bool]int{true: 0, false: 1}[k == "conflict"]; len(w) != want {
			t.Errorf("기본값 L1, %s: %d건이어야 한다: %v", k, want, w)
		}
	}
	for k, w := range all(unset, fL2) {
		if want := map[bool]int{true: 1, false: 2}[k == "conflict"]; len(w) != want {
			t.Errorf("기본값 L2, %s: %d건이어야 한다: %v", k, want, w)
		}
	}
}
