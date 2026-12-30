// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning_test

// 경고 넷이 **플레이북에 실제로 들어가는 조각**을 보고 판정하는가.
//
// 전에는 경고가 언제나 도구가 만든 조각을 가정했다. 그래서 계획이 직접 적은 조각에 없는 문제를
// 알리고(security.provider.3인데 2번 자리 경고), 있는 문제를 놓쳤다(Groups가 주석인데 조용함).

import (
	"os"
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

		// java.security의 그룹 줄은 JDK의 TLS도 BCJSSE도 읽지 않는다. config-only는 줄이 어떻든 불완전이고,
		// provider 주입은 줄이 어떻든 그것 때문에 불완전이 되지 않는다.
		{"JCA config-only, 목표 그룹", fJCA, fConfig, mlkem, "jdk.tls.namedGroups=X25519MLKEM768,x25519\n", "does not enable a hybrid group"},
		{"JCA config-only, 목표 그룹, 목표 없음", fJCA, fConfig, "", "jdk.tls.namedGroups=X25519MLKEM768,x25519\n", "does not enable a hybrid group"},
		{"JCA config-only, 고전 그룹만", fJCA, fConfig, mlkem, "jdk.tls.namedGroups=x25519\n", "does not enable a hybrid group"},
		{"JCA config-only, 서명 목표", fJCA, fConfig, "ML-DSA", "keystore.type=pkcs12\n", "signature algorithm"},
		{"JCA 주입, 목표 그룹", fJCA, fInject, mlkem, reg + "jdk.tls.namedGroups=X25519MLKEM768\n", ""},
		{"JCA 주입, 주석", fJCA, fInject, mlkem, reg + "! jdk.tls.namedGroups=X25519MLKEM768\n", ""},
		{"JCA 주입, 주석, 목표 없음", fJCA, fInject, "", reg + "# jdk.tls.namedGroups=X25519MLKEM768\n", ""},
		{"JCA 주입, 고전 그룹만", fJCA, fInject, mlkem, reg + "jdk.tls.namedGroups=x25519\n", ""},
		{"JCA 주입, 서명 목표", fJCA, fInject, "ML-DSA", reg, "signature algorithm"},
		{"JCA 주입에 없음, 목표 없음", fJCA, fInject, "", reg, ""},
		{"JCA 주입에 없음, 목표 있음", fJCA, fInject, mlkem, reg, ""},
		{"JCA config-only에 없음", fJCA, fConfig, mlkem, "keystore.type=pkcs12\n", "does not enable a hybrid group"},

		// 도구가 만든 조각 — 판정이 전과 같다.
		{"생성 OpenSSL KEM", fOSSL, fInject, mlkem, "", ""},
		{"생성 JCA KEM", fJCA, fInject, mlkem, "", ""},
		{"생성 목표 없음", fOSSL, fConfig, "", "", "target_algorithm is unset"},
		{"생성 JCA 목표 없음", fJCA, fInject, "", "", "target_algorithm is unset"},
		{"생성 JCA 모르는 목표", fJCA, fInject, "no-such-alg", "", "does not resolve"},
		{"생성 JCA 서명", fJCA, fInject, "ML-DSA", "", "signature algorithm"},
		{"생성 JCA config-only", fJCA, fConfig, mlkem, "", "does not enable a hybrid group"},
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
		{"생성, 아는 이름", "BC", "", "", "(usually SunRsaSign on JDK defaults) drops off the list. Its services do not necessarily all move", ""},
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
		a := fragAction(id, fJCA, fInject, "ML-DSA", "security.provider."+slot+"=<fill>\n")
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

// 옛 도구가 만든 조각이 계획에 저장되어 있으면, 그대로 놓되 도구가 만든 것으로 판정한다. 그러지 않으면 목표가
// 비었거나 모르는 이름인 옛 계획의 빈칸이 판을 올린 것만으로 사라진다. 본문은 **배포본이 낸 것**이다
// (testdata/jca-inject/README.md). 지금 코드로 만들면 둘이 함께 틀려도 통과한다.
func TestStoredFragmentsOfPublishedVersions(t *testing.T) {
	cases := map[string]struct{ target, choice, class, gap, noClass string }{
		"bc-mlkem":         {mlkem, "BC", "", "", ""},
		"bc-unset":         {"", "BC", "", "target_algorithm is unset", ""},
		"bc-unknown":       {"no-such-alg", "BC", "", "does not resolve", ""},
		"bc-signature":     {"ML-DSA (FIPS 204)", "BC", "", "signature algorithm", ""},
		"bcfips-mlkem":     {mlkem, "BCFIPS", "", "", ""},
		"acme-noclass":     {mlkem, "acme", "", "", "provider_class is unset"},
		"acme-class-unset": {"", "acme", "com.acme.P", "target_algorithm is unset", ""},
		"default-mlkem":    {mlkem, "", "", "", ""},
	}
	for _, version := range []string{"v0.10.0", "v0.29.1"} {
		files, err := os.ReadDir("testdata/jca-inject/" + version)
		if err != nil || len(files) != len(cases) {
			t.Fatalf("%s: 본문 %d개, 기대 %d개: %v", version, len(files), len(cases), err)
		}
		for name, tc := range cases {
			t.Run(version+"/"+name, func(t *testing.T) {
				raw, err := os.ReadFile("testdata/jca-inject/" + version + "/" + name + ".txt")
				if err != nil {
					t.Fatal(err)
				}
				a := fragAction("a1", fJCA, fInject, tc.target, string(raw))
				a.ProviderChoice, a.ProviderClass = tc.choice, tc.class
				check := func(what, want string, w []string) {
					if want == "" && len(w) != 0 || want != "" && (len(w) != 1 || !strings.Contains(w[0], want)) {
						t.Errorf("%s: 기대 %q: %v", what, want, w)
					}
				}
				check("목표", tc.gap, provisioning.TargetAlgorithmWarningsAt(planOf(a), fL2))
				check("등록", tc.noClass, provisioning.ProviderClassWarningsAt(planOf(a), fL2))
				// 저장된 조각은 한 글자도 고치지 않고 놓는다.
				var in strings.Builder
				for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
					in.WriteString("          " + line + "\n")
				}
				if pb := provisioning.GenerateProvisioningPlaybook(planOf(a), fL2); !strings.Contains(pb, "        content: |\n"+in.String()) || strings.Count(pb, "content: |") != 1 {
					t.Errorf("저장된 조각이 그대로 놓이지 않았다:\n%s", pb)
				}
				// 한 글자라도 손댔으면 사람이 쓴 것이다. 그룹 줄과 목표로는 세지 않는다.
				if tc.gap != "" && tc.gap != "signature algorithm" {
					a.ConfigArtifact = strings.Replace(string(raw), "# stage the JAR", "# Stage the JAR", 1)
					check("손댄 조각", "", provisioning.TargetAlgorithmWarningsAt(planOf(a), fL2))
				}
			})
		}
	}
}

// 주입의 안내 둘 — 그룹이 바뀌지 않는다는 것과, BC 없이 BCJSSE만 지정했다는 것.
func TestProviderTLSNotices(t *testing.T) {
	const (
		bc   = "org.bouncycastle.jce.provider.BouncyCastleProvider"
		fips = "org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider"
		pqc  = "org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider"
		tls  = "org.bouncycastle.jsse.provider.BouncyCastleJsseProvider"
	)
	reg := func(classes ...string) string {
		var b strings.Builder
		for i, c := range classes {
			b.WriteString("security.provider." + string(rune('2'+i)) + "=" + c + "\n")
		}
		return b.String()
	}
	for _, tc := range []struct {
		name, artifact string
		n              int  // 안내 수
		alone          bool // BC를 확인하라는 안내가 있는가
	}{
		{"BC만", reg(bc), 1, false},
		{"BCJSSE만", reg(tls), 2, true},
		{"BCJSSE에 인자", reg(tls + " fips:BC"), 2, true},
		{"BC, BCJSSE", reg(bc, tls), 1, false},
		{"BCJSSE, BC", reg(tls, bc), 1, false},
		{"BC, 인자를 붙인 BCJSSE", reg(bc, tls+" fips:BC"), 1, false},
		{"BCFIPS, BCJSSE", reg(fips, tls+" fips:BCFIPS"), 1, false},
		{"BCPQC는 BC가 아니다", reg(pqc, tls), 2, true},
		{"BC가 주석", "#" + reg(bc) + "security.provider.3=" + tls + "\n", 2, true},
		{"BC가 빈 자리 뒤에 있어 읽히지 않는다", reg(tls, "", bc), 2, true},
		{"BCJSSE가 빈 자리 뒤에 있어 읽히지 않는다", reg(bc, "", tls), 1, false},
		{"이름 BCJSSE는 등록이 아니다", reg("BCJSSE"), 1, false},
		{"자리표시자뿐", reg("<acme: check>"), 0, false},
		{"등록 줄 없음", "keystore.type=pkcs12\n", 0, false},
		{"생성 BC", "", 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := fragAction("a1", fJCA, fInject, mlkem, tc.artifact)
			w := provisioning.ProviderTLSNoticesAt(planOf(a), fL2)
			all := strings.Join(w, "\n")
			if len(w) != tc.n || strings.Contains(all, "Check whether the target JVM already registers BC") != tc.alone {
				t.Errorf("안내 %d건, BC 확인=%v이어야 한다: %v", tc.n, tc.alone, w)
			}
			if tc.n > 0 && !strings.Contains(all, "specifies a provider registration") {
				t.Errorf("등록을 지정한다는 말이 없다: %v", w)
			}
			a.AutomationLevel = fL1
			if w := provisioning.ProviderTLSNoticesAt(planOf(a), fL2); len(w) != 0 {
				t.Errorf("L1은 조각을 놓지 않는다: %v", w)
			}
		})
	}
	gen := fragAction("a1", fJCA, fInject, mlkem, "")
	gen.ProviderChoice, gen.ProviderClass = "BCJSSE", tls
	if w := provisioning.ProviderTLSNotices(planOf(gen)); len(w) != 2 {
		t.Errorf("provider_class로 만든 BCJSSE 등록도 알려야 한다: %v", w)
	}
	for _, a := range []*provisioningv1.RemediationAction{fragAction("a1", fJCA, fConfig, mlkem, reg(tls)), fragAction("a1", fOSSL, fInject, mlkem, "")} {
		if w := provisioning.ProviderTLSNotices(planOf(a)); len(w) != 0 {
			t.Errorf("JCA 주입이 아니면 안내가 없다: %v", w)
		}
	}
}

// 2번 자리는 JDK 기본값에서 SunRsaSign의 자리다. JAR이 없으면 RSA 키 생성을 맡을 provider가 없어진다(실측 17 이상).
func TestSlotTwoWarningTellsWhatAMissingJarCosts(t *testing.T) {
	for artifact, want := range map[string]bool{
		"":                                 true,
		"security.provider.2=com.acme.P\n": true,
		"security.provider.2=com.acme.P\nsecurity.provider.3=com.acme.Q\n":                  true,
		"security.provider.3=com.acme.P\n":                                                  false,
		"security.provider.12=com.acme.P\n":                                                 false,
		"security.provider.2=com.acme.P\nsecurity.provider.3=SunRsaSign\n":                  false,
		"security.provider.2=com.acme.P\nsecurity.provider.3=sun.security.rsa.SunRsaSign\n": false,
	} {
		w := provisioning.ProviderSlotWarningsAt(planOf(fragAction("a1", fJCA, fInject, mlkem, artifact)), fL2)
		if len(w) != 1 || (strings.Contains(w[0], "generate RSA keys") && strings.Contains(w[0], "17.0.19")) != want {
			t.Errorf("%q: RSA 안내=%v이어야 한다: %v", artifact, want, w)
		}
	}
}

// config-only를 L3로 내면 하는 일 없이 활성화와 재시작이 돈다.
func TestJCAConfigOnlyAtL3SaysTheHooksStillRun(t *testing.T) {
	a := fragAction("a1", fJCA, fConfig, mlkem, "")
	for _, tc := range []struct {
		own, def provisioningv1.DeployAutomationLevel
		hooks    *provisioningv1.ActivationHooks
		want     bool
	}{
		{fL3, fL2, &provisioningv1.ActivationHooks{Restart: "svc restart"}, true},
		{fL0, fL3, &provisioningv1.ActivationHooks{Activate: "x"}, true},
		{fL2, fL3, &provisioningv1.ActivationHooks{Restart: "svc restart"}, false},
		{fL3, fL2, nil, false},
	} {
		a.AutomationLevel, a.Activation = tc.own, tc.hooks
		w := provisioning.TargetAlgorithmWarningsAt(planOf(a), tc.def)
		if len(w) != 1 || strings.Contains(w[0], "hooks still run") != tc.want {
			t.Errorf("%s/%s: 훅 안내=%v이어야 한다: %v", tc.own, tc.def, tc.want, w)
		}
	}
}
