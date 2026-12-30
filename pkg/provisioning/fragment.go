// SPDX-FileCopyrightText: 2026 Great Honor <randyinthedev@gmail.com>
// SPDX-License-Identifier: Apache-2.0

package provisioning

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	commonv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/common/v1"
	provisioningv1 "github.com/randyinthedev-hash/pqcota-common/gen/pqcota/provisioning/v1"
	"github.com/randyinthedev-hash/pqcota-common/pkg/kernel/registry"
)

// 이 파일은 **실제로 배치될 config 조각**을 읽는다. 경고는 계획의 필드가 아니라 이 내용으로 판정한다.
//
// 조각은 계획이 직접 적을 수도 있고(config_artifact) 도구가 만들 수도 있다(Render). 전에는 경고가 언제나
// 도구가 만든 조각을 가정해, 직접 적은 조각에 없는 문제를 알리거나 있는 문제를 놓쳤다.
//
// 읽는 것은 경고에 필요한 줄뿐이다. openssl.cnf의 섹션이 서로 이어지는지, .include한 파일에 무엇이
// 있는지는 보지 않는다. 조각이 시스템 설정에 포함되는 배치에서는 조각만으로 알 수 없기 때문이다.

// placedConfigs — 플레이북이 config 조각을 배치하는 조치(L2 이상의 config-only·provider 주입).
// 플레이북과 같은 규칙(LevelFor·installsAt)을 쓴다. L1 조치의 조각은 놓이지 않으므로 여기 없다.
func placedConfigs(as []*provisioningv1.RemediationAction, fallback provisioningv1.DeployAutomationLevel) []*provisioningv1.RemediationAction {
	var out []*provisioningv1.RemediationAction
	for _, a := range actionsAt(as, fallback, installsAt) {
		switch a.GetKind() {
		case provisioningv1.RemediationKind_REMEDIATION_KIND_CONFIG_ONLY,
			provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT:
			out = append(out, a)
		}
	}
	return out
}

func isJCA(a *provisioningv1.RemediationAction) bool {
	return a.GetCryptoRuntime() == commonv1.CryptoRuntime_CRYPTO_RUNTIME_JCA
}

// isInject — provider 주입 조치인가.
func isInject(a *provisioningv1.RemediationAction) bool {
	return a.GetKind() == provisioningv1.RemediationKind_REMEDIATION_KIND_PROVIDER_INJECT
}

// isGenerated — 배치될 조각이 도구가 만든 것과 같은가(비었거나, FillPlan이 채운 그대로거나). JCA 주입은
// v0.30.0에서 조각이 바뀌었으므로 그 전 판이 채운 것도 알아본다(isOldJCAInject).
func isGenerated(a *provisioningv1.RemediationAction) bool {
	cfg := ActionConfig(a)
	return cfg == Render(a) || isJCA(a) && isInject(a) && isOldJCAInject(a, cfg)
}

// setting — 조각의 살아 있는(주석이 아닌) 설정 한 줄. section은 openssl.cnf에만 있다.
type setting struct{ section, key, value string }

// settings — 조각에서 살아 있는 설정을 순서대로 읽는다. 줄 끝 `\`의 이어쓰기를 푼다.
// openssl.cnf와 java.security(Properties)는 주석과 구분자 규칙이 달라 갈라 읽는다.
func settings(cfg string, jca bool) []setting {
	var out []setting
	section, carry := "", ""
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if carry == "" && isComment(line, jca) {
			continue
		}
		if !jca {
			line, _, _ = strings.Cut(line, "#") // openssl.cnf는 값 뒤에도 주석이 온다. Properties는 아니다.
			line = strings.TrimSpace(line)
		}
		line, carry = carry+line, ""
		if strings.HasSuffix(line, `\`) {
			carry = strings.TrimSuffix(line, `\`)
			continue
		}
		if !jca && strings.HasPrefix(line, "[") {
			section = strings.TrimSpace(strings.Trim(line, "[]"))
			continue
		}
		if k, v, ok := splitSetting(line, jca); ok {
			out = append(out, setting{section, k, v})
		}
	}
	if k, v, ok := splitSetting(carry, jca); ok {
		out = append(out, setting{section, k, v})
	}
	return out
}

func isComment(line string, jca bool) bool {
	return strings.HasPrefix(line, "#") || (jca && strings.HasPrefix(line, "!"))
}

func splitSetting(line string, jca bool) (key, value string, ok bool) {
	i := strings.Index(line, "=")
	if jca { // Properties의 구분자는 `=`·`:`·공백이다
		i = strings.IndexAny(line, "=: \t")
	}
	if i <= 0 {
		return "", "", false
	}
	value = strings.TrimSpace(line[i:])
	if value != "" && (value[0] == '=' || value[0] == ':') {
		value = strings.TrimSpace(value[1:])
	}
	return strings.TrimSpace(line[:i]), value, true
}

// isGroupsKey — openssl.cnf에서 TLS 그룹을 정하는 키인가. Groups와 옛 이름 Curves를 대소문자 구분 없이 받고,
// 앞에 `이름.`을 붙일 수 있다.
func isGroupsKey(key string) bool {
	if _, after, ok := strings.Cut(key, "."); ok {
		key = after
	}
	return strings.EqualFold(key, "Groups") || strings.EqualFold(key, "Curves")
}

type groupsState int

const (
	groupsAbsent    groupsState = iota // 그룹 줄이 없다
	groupsCommented                    // 주석으로만 있다
	groupsOther                        // 살아 있지만 목표에 맞는 PQC 그룹이 없다
	groupsPQC                          // 목표에 맞는 PQC 그룹을 켠다
)

// readGroups — openssl.cnf 조각의 그룹 줄이 목표 알고리즘에 맞는 PQC 그룹을 켜는가. value는 살아 있는 줄의 값이다.
// 목표가 KEM이면 같은 계열이어야 하고, 목표가 비었거나 모르는 이름이면 PQC KEM 그룹이기만 하면 된다.
// JCA에는 쓰지 않는다. java.security의 그룹 줄은 읽히지 않으므로 어떻게 적혔는지가 뜻이 없다.
func readGroups(cfg, target string) (st groupsState, value string) {
	want, known := registry.MatchPQC(target)
	last := map[string]string{} // 한 섹션에 같은 키가 여럿이면 마지막 값이 쓰인다
	var order []string
	for _, s := range settings(cfg, false) {
		if !isGroupsKey(s.key) {
			continue
		}
		if _, ok := last[s.section]; !ok {
			order = append(order, s.section)
		}
		last[s.section] = s.value
	}
	for _, sec := range order {
		st, value = groupsOther, last[sec]
		for _, g := range offeredGroups(value) {
			if alg, ok := registry.MatchPQC(g); ok && alg.Kind == registry.KindKEM && (!known || alg.Family == want.Family) {
				return groupsPQC, value
			}
		}
	}
	if st == groupsOther {
		return st, value
	}
	for _, raw := range strings.Split(cfg, "\n") {
		line := strings.TrimSpace(raw)
		if !isComment(line, false) {
			continue
		}
		body := strings.TrimLeft(line, "#! \t")
		if i := strings.IndexAny(body, "=:"); i > 0 && isGroupsKey(strings.TrimSpace(body[:i])) {
			return groupsCommented, ""
		}
	}
	return groupsAbsent, ""
}

var groupName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// offeredGroups — 그룹 목록이 결국 제안하는 이름. 목록을 읽을 수 없으면 nil이다.
//
// OpenSSL은 `:`(3.5부터 `/`도)로 나누고 앞에서부터 차례로 적용한다. 3.5.9에서 잰 규칙(이름은 대소문자를
// 가리지 않는다):
//   - `-이름`은 그때까지의 목록에서 뺀다. 뒤에 다시 적으면 다시 들어간다. `?`·`*`가 함께 붙어도 뺀다.
//   - `DEFAULT`는 기본 목록을 그 자리에 더한다. 그 안의 PQC 그룹은 X25519MLKEM768 하나다.
//   - 쉼표처럼 이름에 올 수 없는 글자가 있으면 줄 전체가 무시된다.
func offeredGroups(value string) []string {
	value = strings.ReplaceAll(value, `"`, "")
	var out []string
	remove := func(name string) {
		out = slices.DeleteFunc(out, func(g string) bool { return strings.EqualFold(g, name) })
	}
	for _, item := range strings.FieldsFunc(value, func(r rune) bool { return r == ':' || r == '/' }) {
		item = strings.TrimSpace(item)
		name := strings.TrimLeft(item, "?*-")
		if !groupName.MatchString(name) {
			return nil
		}
		drop := strings.Contains(item[:len(item)-len(name)], "-")
		if strings.EqualFold(name, "DEFAULT") {
			if drop {
				continue // `-DEFAULT`는 아무것도 빼지 않는다
			}
			name = "X25519MLKEM768"
		}
		remove(name)
		if !drop {
			out = append(out, name)
		}
	}
	return out
}

var providerSlot = regexp.MustCompile(`^security\.provider\.(\d+)$`)

// registration — java.security의 provider 등록 한 줄.
type registration struct{ slot, class string }

// placeholder — 클래스 이름이 아직 채워지지 않았다. `<`는 자바 클래스 이름에 올 수 없다.
func (r registration) placeholder() bool { return strings.HasPrefix(r.class, "<") }

// is — 이 줄이 그 클래스를 등록하는가. 클래스 뒤에는 인자가 올 수 있다(`…BouncyCastleJsseProvider fips:BC`).
func (r registration) is(classes ...string) bool {
	f := strings.Fields(r.class)
	return len(f) > 0 && slices.Contains(classes, f[0])
}

// registers — 등록 가운데 그 클래스가 하나라도 있는가.
func registers(regs []registration, classes ...string) bool {
	return slices.ContainsFunc(regs, func(r registration) bool { return r.is(classes...) })
}

// registrations — 조각이 등록하는 provider와, 빈 채로 끝난 자리 가운데 번호가 가장 낮은 것(없으면 "").
// 같은 자리를 여러 번 적으면 **마지막 값**이 쓰인다. 앞에서 적은 클래스도, 앞에서 비운 것도 남지 않는다.
//
// JDK는 1번부터 차례로 읽다가 빈 값을 만나면 **거기서 멈춘다**(sun.security.jca.ProviderList). 그래서 regs에는
// blank보다 앞의 자리만 둔다. 뒤의 줄은 클래스가 적혀 있어도 등록되지 않으며, unread로 따로 돌려준다.
func registrations(cfg string) (regs, unread []registration, blank string) {
	var all []registration
	at := map[string]int{}
	for _, s := range settings(cfg, true) {
		m := providerSlot.FindStringSubmatch(s.key)
		if m == nil {
			continue
		}
		if i, ok := at[m[1]]; ok {
			all[i].class = s.value
			continue
		}
		at[m[1]] = len(all)
		all = append(all, registration{m[1], s.value})
	}
	for _, r := range all {
		if r.class == "" && (blank == "" || slotBefore(r.slot, blank)) {
			blank = r.slot
		}
	}
	for _, r := range all {
		switch {
		case r.class == "":
		case blank != "" && !slotBefore(r.slot, blank):
			unread = append(unread, r)
		default:
			regs = append(regs, r)
		}
	}
	return regs, unread, blank
}

// slotBefore — 자리 번호를 수로 비교한다. 글자로 비교하면 10이 9보다 앞선다.
func slotBefore(a, b string) bool {
	x, _ := strconv.Atoi(a)
	y, _ := strconv.Atoi(b)
	return x < y
}

// slotLines — 경고에 적을 줄 이름들.
func slotLines(regs []registration) string {
	lines := make([]string, len(regs))
	for i, r := range regs {
		lines[i] = "`security.provider." + r.slot + "`"
	}
	return strings.Join(lines, ", ")
}
