// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning_test

import (
	"strings"
	"testing"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	provisioningv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/provisioning/v1"
	"github.com/randyinthedev-hash/pqcota-provisioning/pkg/provisioning"
)

func action(rt commonv1.CryptoRuntime, kind provisioningv1.RemediationKind, target, provider string) *provisioningv1.RemediationAction {
	return &provisioningv1.RemediationAction{
		TargetNodeId:    "web-01",
		CryptoRuntime:   rt,
		Kind:            kind,
		TargetAlgorithm: target,
		ProviderChoice:  provider,
	}
}

// OpenSSL config-only (3.5+): 하이브리드 그룹 활성화만, provider 로드 없음(프로비저닝 설계 §4.1).
func TestRenderOpenSSLConfigOnly(t *testing.T) {
	art := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
		provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY, "ML-KEM (FIPS 203)", ""))
	for _, want := range []string{"[system_default_sect]", "Groups", "X25519MLKEM768"} {
		if !strings.Contains(art, want) {
			t.Errorf("the config-only fragment is missing %q:\n%s", want, art)
		}
	}
	if strings.Contains(art, "module") {
		t.Errorf("config-only must load no provider (no module line):\n%s", art)
	}
}

// OpenSSL provider-inject (3.0+): provider 모듈 로드 + 활성화 + 그룹(프로비저닝 설계 §4.1).
// 머리말이 판 상한을 적지 않는지도 본다. 생성기는 OpenSSL 판을 보지 않으므로 3.5+ 노드에도 같은 조각이 간다.
func TestRenderOpenSSLProviderInject(t *testing.T) {
	art := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "oqsprovider"))
	for _, want := range []string{"provider_sect", "activate = 1", "module", "oqsprovider", "X25519MLKEM768"} {
		if !strings.Contains(art, want) {
			t.Errorf("the provider-inject fragment is missing %q:\n%s", want, art)
		}
	}
	if !strings.Contains(art, "OpenSSL 3.0+ provider injection") || strings.Contains(art, "3.0-3.4") {
		t.Errorf("the header must say 3.0+ and carry no upper bound:\n%s", art)
	}
}

// 목적: 생성한 조각을 OPENSSL_CONF로 직접 가리켜도 먹는 상태를 유지한다.
// [openssl_init]은 최상위 `openssl_conf = openssl_init`이 있어야 읽힌다 — 그 줄이 빠지면
// 배치도 되고 sha256 게이트도 통과하는데 provider는 안 올라오는, 가장 알아채기 어려운 실패가 된다
// (실물 oqsprovider로 재현했다). 섹션보다 **앞**이어야 하므로 위치까지 본다.
func TestRenderOpenSSLConfigIsUsableStandalone(t *testing.T) {
	kinds := map[string]provisioningv1.RemediationKind{
		"config-only":     provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY,
		"provider-inject": provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT,
	}
	for name, kind := range kinds {
		t.Run(name, func(t *testing.T) {
			art := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
				kind, "ML-KEM (FIPS 203)", ""))
			at := strings.Index(art, "openssl_conf = openssl_init")
			if at < 0 {
				t.Fatalf("the top-level directive is missing — OpenSSL will never read [openssl_init]:\n%s", art)
			}
			if sect := strings.Index(art, "["); sect >= 0 && at > sect {
				t.Errorf("the top-level directive sits after the first section (%d at %d) — it would belong to that section:\n%s", sect, at, art)
			}
		})
	}
}

// config로 주입 불가한 조치(포크 교체 등)는 정직하게 비-config 조치임을 명시(프로비저닝 설계 §4.1 "레거시를 건드리나").
func TestRenderOpenSSLNonConfig(t *testing.T) {
	art := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL,
		provisioningv1.RemediationKind_REMEDIATION_KIND_FORK_REPLACE, "ML-KEM (FIPS 203)", ""))
	if !strings.Contains(art, "#") || strings.Contains(art, "[system_default_sect]") {
		t.Errorf("a fork replacement must be a commented remediation, not a config fragment:\n%s", art)
	}
}

// JCA config-only — 살아 있는 줄이 없는 조각이다. 파일은 여전히 놓이므로 비어 있으면 안 되고, 왜 아무것도
// 설정하지 않는지가 조각에 있어야 한다.
func TestRenderJCAConfigOnly(t *testing.T) {
	art := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY, "ML-KEM (FIPS 203)", "JDK-native"))
	for _, line := range strings.Split(strings.TrimRight(art, "\n"), "\n") {
		if !strings.HasPrefix(line, "#") {
			t.Errorf("a JCA config-only fragment must be comments only, found %q", line)
		}
	}
	for _, want := range []string{"ML-KEM (FIPS 203)", "sets nothing", "system property jdk.tls.namedGroups"} {
		if !strings.Contains(art, want) {
			t.Errorf("the config-only fragment is missing %q:\n%s", want, art)
		}
	}
}

// JCA provider-inject: provider 클래스 등록 + JAR 배치(프로비저닝 설계 §4.2). BC/BCFIPS 라우팅.
func TestRenderJCAProviderInject(t *testing.T) {
	bc := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BC"))
	for _, want := range []string{"security.provider.", "BouncyCastleProvider", "does not change the groups"} {
		if !strings.Contains(bc, want) {
			t.Errorf("the BC provider-inject is missing %q:\n%s", want, bc)
		}
	}
	fips := provisioning.Render(action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BCFIPS"))
	if !strings.Contains(fips, "BouncyCastleFipsProvider") {
		t.Errorf("BCFIPS must use the FIPS provider class:\n%s", fips)
	}
}

// FillPlan — 계획의 모든 조치에 config_artifact를 결정론적으로 채운다(§1.2).
func TestFillPlan(t *testing.T) {
	p := &provisioningv1.FinalizedPlan{Actions: []*provisioningv1.RemediationAction{
		action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_OPENSSL, provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY, "ML-KEM (FIPS 203)", ""),
		action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA, provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BC"),
	}}
	provisioning.FillPlan(p)
	for i, a := range p.GetActions() {
		if a.GetConfigArtifact() == "" {
			t.Errorf("actions[%d] has no config_artifact", i)
		}
	}
}

// provider_class를 명시하면 커스텀 JCA provider도 계획만으로 완결된다(placeholder 없음).
func TestRenderJCAExplicitProviderClass(t *testing.T) {
	out := provisioning.Render(&provisioningv1.RemediationAction{
		CryptoRuntime:   commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		Kind:            provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT,
		TargetAlgorithm: "ML-KEM (FIPS 203)",
		ProviderChoice:  "acme-jce",
		ProviderClass:   "com.acme.jce.AcmeProvider",
	})
	if !strings.Contains(out, "security.provider.2=com.acme.jce.AcmeProvider") {
		t.Errorf("the FQCN given must be registered verbatim:\n%s", out)
	}
	if strings.Contains(out, "placeholder") {
		t.Errorf("a class name was given, yet the placeholder warning remains:\n%s", out)
	}
}

// 명시가 없고 알려지지 않은 이름이면 placeholder + 해결 방법을 안내한다(추측 금지).
func TestRenderJCAUnknownProviderKeepsPlaceholder(t *testing.T) {
	out := provisioning.Render(&provisioningv1.RemediationAction{
		CryptoRuntime:   commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		Kind:            provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT,
		TargetAlgorithm: "ML-KEM (FIPS 203)",
		ProviderChoice:  "acme-jce",
	})
	for _, want := range []string{"placeholder", "provider_class", "<acme-jce:"} {
		if !strings.Contains(out, want) {
			t.Errorf("the guidance for an unknown provider is missing %q:\n%s", want, out)
		}
	}
}

// JAR 배치 안내는 실제 배치 경로와 JDK 세대 차이를 밝혀야 한다(lib/ext는 JDK 9에서 제거됨).
func TestRenderJCAJarPlacementGuidance(t *testing.T) {
	out := provisioning.Render(&provisioningv1.RemediationAction{
		CryptoRuntime:   commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		Kind:            provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT,
		TargetAlgorithm: "ML-KEM (FIPS 203)",
		ProviderChoice:  "BC",
	})
	if !strings.Contains(out, provisioning.ModulePath("BC", true)) {
		t.Errorf("the guidance does not mention the actual staging path:\n%s", out)
	}
	if !strings.Contains(out, "JDK 9+") {
		t.Errorf("no JDK 9+ guidance — lib/ext was removed in 9:\n%s", out)
	}
}

// BC 기본 클래스의 정답은 **버전에 달렸다** — 실측: 1.80/1.81의 BouncyCastleProvider에는 ML-KEM
// 서비스가 17개, 1.78.1에는 0개(Kyber는 BouncyCastlePQCProvider에 따로). 계획은 JAR 버전을
// 알려주지 않으므로, 기본값을 쓰되 그 전제를 조각에 적는다 — 알리지 않고 단언하지 않는다(§2.5).
func TestBCDefaultClassStatesVersionAssumption(t *testing.T) {
	bc := action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BC")
	out := provisioning.Render(bc)
	for _, want := range []string{"1.80+", "BouncyCastlePQCProvider", "provider_class"} {
		if !strings.Contains(out, want) {
			t.Errorf("the BC default does not state its version assumption (%q):\n%s", want, out)
		}
	}

	// 계획이 클래스를 명시했으면 그것은 저자의 결정이라 도구가 전제를 덧붙이지 않는다.
	bc.ProviderClass = "com.acme.AcmeProvider"
	if out := provisioning.Render(bc); strings.Contains(out, "1.80+") {
		t.Errorf("a BC version assumption was attached to an explicit class:\n%s", out)
	}

	// BCFIPS는 다른 아티팩트라 BC 세대 문제와 무관하다.
	fips := action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BCFIPS")
	if out := provisioning.Render(fips); strings.Contains(out, "1.80+") {
		t.Errorf("a BC version assumption was attached to BCFIPS:\n%s", out)
	}
}

// 생성 JCA 조각에는 그룹 줄이 없다. JDK의 TLS도 BCJSSE도 java.security의 jdk.tls.namedGroups를 읽지 않으므로
// (실측: Temurin 8~25, BouncyCastle 1.85) 적어 두면 설정된 것처럼 읽히기만 한다. 주석으로도 남기지 않는다.
func TestGeneratedJCAFragmentsSetNoGroups(t *testing.T) {
	for _, kind := range []provisioningv1.RemediationKind{fConfig, fInject} {
		for _, target := range []string{mlkem, "Kyber768", "ML-DSA (FIPS 204)", ""} {
			out := provisioning.Render(action(fJCA, kind, target, "BC"))
			for _, bad := range []string{"jdk.tls.namedGroups=", "jdk.tls.namedGroups:", "X25519"} {
				if strings.Contains(out, bad) {
					t.Errorf("%s %q: %q가 있으면 안 된다:\n%s", kind, target, bad, out)
				}
			}
		}
	}
	// 목표가 다르면 조각도 달라야 한다 — 같아지면 배치 경로가 합쳐져 롤백이 옛 경로를 놓친다.
	if provisioning.Render(action(fJCA, fConfig, mlkem, "")) == provisioning.Render(action(fJCA, fConfig, "Kyber768", "")) {
		t.Error("목표가 다른 두 config-only 조각이 같다")
	}
}

// ★ `security.provider.2=`는 **끼워 넣지 않고 그 자리를 대체한다** — 실측: JDK 21에서 이 줄을
// 적용하면 provider 목록이 12개 그대로이고 원래 2번이던 SunRsaSign이 사라진다. 그 서비스가 모두
// 새 provider로 가지는 않고, 뽑히는 provider도 알고리즘과 서비스 종류마다 다르다. 삽입처럼 읽히는 문구를 쓰면 생성물이 거짓말을 한다.
func TestProviderSlotReplacementIsStated(t *testing.T) {
	bc := action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT, "ML-KEM (FIPS 203)", "BC")
	out := provisioning.Render(bc)
	if !strings.Contains(out, "security.provider.2=") {
		t.Fatalf("the registration line is missing:\n%s", out)
	}
	for _, want := range []string{"takes over slot 2", "SunRsaSign", "renumber the entries", "depends on the\n#   algorithm and the service type", "may be none"} {
		if !strings.Contains(out, want) {
			t.Errorf("the fragment does not state that it takes over the slot (%q):\n%s", want, out)
		}
	}

	for _, bad := range []string{"dispatched first", "moves RSA services"} {
		if strings.Contains(out, bad) {
			t.Errorf("조각이 단정하면 안 된다(%q):\n%s", bad, out)
		}
	}

	// 조각 안 주석은 열어봐야 보이므로 stderr 경고로도 나가야 한다.
	plan := &provisioningv1.FinalizedPlan{Actions: []*provisioningv1.RemediationAction{bc}}
	if w := provisioning.ProviderSlotWarnings(plan); len(w) != 1 || !strings.Contains(w[0], "takes over") {
		t.Errorf("an injection must carry the slot-takeover warning: %v", w)
	}
	// config-only는 provider를 등록하지 않으므로 경고 대상이 아니다.
	cfg := action(commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA,
		provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY, "ML-KEM (FIPS 203)", "")
	if w := provisioning.ProviderSlotWarnings(&provisioningv1.FinalizedPlan{
		Actions: []*provisioningv1.RemediationAction{cfg}}); len(w) != 0 {
		t.Errorf("config-only must not emit a slot warning: %v", w)
	}
}
