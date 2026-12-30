[English](README.md) · 한국어

# cmd/: 전환물 생성의 진입점

전환물 생성 단계의 CLI(Go 바이너리)입니다. 확정된 계획에 **승인 서명을 붙이고**, 그 계획에서 **Ansible 플레이북을 생성하고**, **되돌림의 근거를 보존합니다.** 네 범주로 나뉩니다.

**모든 명령은 `--version`(또는 `-version`) 하나만 주면 판을 한 줄로 냅니다.** 예를 들면 `pqcota-provision v0.29.1 (go1.26.12 linux/amd64)`이고, 다른 일은 하지 않습니다. 릴리스가 아닌 빌드는 `not a release build`라고 적습니다. 소스 커밋은 이 줄이 아니라 릴리스 manifest에 있습니다. 다른 인자와 함께 주면 `--version`도 여느 인자처럼 읽힙니다.

**플레이북의 내용과 순서는 모두 생성기가 정합니다.** 사용자가 하는 일은 그것을 자신의 Ansible로 실행하는 것입니다. 자체 원격 실행 엔진은 없습니다.

## ① 생성: 확정된 계획에서 플레이북 만들기

### `pqcota-provision`

```
pqcota-provision [--level l1|l2|l3] [--rollback] [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
```

| 인자 · 옵션 | 하는 일 |
|---|---|
| `<plan.json>` | 확정된 계획(`FinalizedPlan`)입니다. **`PLAN_STATUS_FINALIZED`가 아니면 거부합니다** |
| `--level l1` | **스테이징만**: 모듈을 대상에 두는 데까지입니다 |
| `--level l2`(기본값) | **설치까지.** 모듈 배치 + 설정 조각 배치입니다 |
| `--level l3` | **활성화와 재시작까지.** 계획의 `activation` 훅(`pre`, `activate`, `deactivate`, `restart`)을 의미 있는 순서로 펼칩니다 |
| `--rollback` | 역방향 플레이북입니다. 정방향이 둔 파일을 제거합니다 |
| `--allow-incomplete` | 계획에 빈 곳이 있어도 **0으로 종료합니다.** 경고는 여전히 나옵니다 |
| `--allow-unverified-approvals` | 확인할 키가 없어도 **그대로 진행합니다.** 기본값은 거부입니다 |
| `--dsn <postgres>` | 이력에서 변경 전 발견 항목을 읽고, **변경 전 상태를 기록해** 추가 전용 기록으로 보존합니다. 형식은 [DSN](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.ko.md#pqcota-hosts)을 보세요 |

| 환경변수 | 하는 일 |
|---|---|
| `PQCOTA_APPROVAL_KEYS` | 쉼표로 구분한 `<approver>=<base64 public key>`입니다. 승인 서명마다 **그 승인자의 키로** 검증합니다. 하나라도 어긋나면 거부하고, 검증된 승인이 하나도 없어도 거부합니다. **비어 있어도 거부합니다** |
| `PQCOTA_REQUIRE_APPROVAL` | `1`은 그대로 받아들입니다. 이제 기본값과 같은 뜻이므로 바뀌는 것이 없습니다 |

**확인할 키가 없으면 거부합니다.** 승인은 책임이 놓이는 자리인데, 아무 문자열이나 그 자리를 채울 수 있다면 자리는 비어 있는 것과 같습니다. 예전에는 경고하고 통과시켰고, 이를 닫는 것은 `PQCOTA_REQUIRE_APPROVAL=1`을 따로 설정한 배포에서만 일어났습니다. 그래서 승인 무결성은 「닫을 수 있는 수단」으로 남고 기본 경로는 열려 있었습니다.

승인 검증을 건너뛰려면 **명령줄에 `--allow-unverified-approvals`를 써야 하며, 다른 수단은 없습니다.** 환경변수로도 열 수 있다면 무엇을 검증했는지가 셸 설정에 가려지고, 로그만으로는 이 출력이 검증된 승인 위에 서 있는지 알 수 없습니다. 열었을 때도 「검증하지 않음」은 그대로 출력됩니다. 검증한 것이 아니라 지나친 것입니다.

서명은 [`pqcota-approve`](#pqcota-approve)가 붙이고, 키 쌍은 `pqcota-common`의 [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.ko.md#pqcota-keygen)이 만듭니다. [예제 실행기](../examples/provisioning/README.ko.md)가 바로 그 경로를 따라갑니다.

**`--level`은 계획이 말하지 않은 액션의 기본값입니다.** 위임 수준은 계약이 정의하는 **자산별 속성**(「결제 서버 = L2, 상태 없는 워커 = L3」)이므로, 액션이 `automation_level`을 밝히면 그것을 따릅니다. 그 값은 승인 서명이 덮으므로, 전역 플래그로 덮어쓰면 승인자가 서명한 위임 수준과 실제로 실행되는 수준이 어긋납니다.

플레이북은 stdout으로 나옵니다. `> provision.yml`로 받으세요.

**빈 곳이 있는 계획은 성공으로 끝나지 않습니다.** 출력은 여전히 나오지만 종료 상태는 **3**입니다. 산출물이 먼저 stdout으로 나가고 경고는 나중에 stderr로 나가므로, 종료 상태까지 0이라면 stderr를 모으지 않는 자동화에서 **불완전한 플레이북이 정상 출력으로 남습니다.** 막지 않는 이유는 손으로 채우는 것이 정당한 경로이기 때문입니다. 알고 넘어갈 때는 `--allow-incomplete`를 쓰세요.

| 종료 상태 | 뜻 |
|---|---|
| `0` | 출력이 나왔고 빈 곳이 없습니다. `--dsn`을 주면 액션마다 스냅샷 참조를 이력에서 찾아 기록에 남깁니다(`pqcota-records`가 `snapshot:` 줄로 보여 줍니다) |
| `1` | **거부**: 이 계획은 실행의 근거가 아닙니다(확정되지 않음, 승인 없음, 액션 없음, 승인을 검증할 수 없음, 승인 검증 실패). 소스 근거만 있는 액션의 참조를 찾지 못해도 거부입니다(아래). 플레이북은 한 줄도 나오지 않고 기록도 남지 않습니다 |
| `1` | 플레이북을 낸 뒤 DB 연결·조회·기록 쓰기가 실패해도 1이며, 이때는 플레이북이 이미 나와 있습니다 |
| `3` | **불완전**: 출력은 나왔지만 빈 곳이 있습니다. 배치되는 설정 조각이 목표 그룹을 켜지 않거나, provider 등록을 지정하지 않거나, JCA config-only 액션의 것이거나(아래), 활성화 훅이나 추적 근거가 비어 있거나, **스냅샷 참조의 모양이 잘못되었거나**(`--dsn` 없이도 잡힙니다), **`--dsn`으로 찾았는데 이력에 없거나, 찾은 스냅샷에 그 발견 항목이 없거나**, `pqcota-snapshot-content/v1` 내용 참조가 내용이 다른 스냅샷 여럿에 맞거나(아래), 런타임 근거도 있는 액션의 소스 근거 참조를 찾지 못했습니다. 어느 쪽인지는 stderr에 이름으로 적힙니다 |
| `2` | 사용법이 틀렸습니다 |

**설정 조각에 관한 경고는 배치되는 조각을 읽고 냅니다**(v0.29.1부터). 액션이 `config_artifact`를 직접 적었으면 도구가 만들었을 조각이 아니라 그 내용으로 판정합니다. L1 액션은 조각을 놓지 않으므로 이 경고가 나오지 않습니다.

| 계획이 직접 적은 조각 | OpenSSL | JCA(`java.security`) |
|---|---|---|
| 그룹 줄이 목표에 맞는 PQC 그룹을 적었다 | 경고 없음 | 이 줄로는 판정하지 않습니다(아래) |
| 그룹 줄이 주석이거나, 그런 그룹을 적지 않았다 | 불완전 | 이 줄로는 판정하지 않습니다 |
| 그룹 줄이 없다 | 불완전: OpenSSL 3.5 전에는 `Groups`에 적어야만 provider의 그룹을 제안하는데, 계획은 판을 말하지 않습니다 | 이 줄로는 판정하지 않습니다 |
| config-only 액션이다 | 위의 줄로 판정합니다 | 조각 내용과 관계없이 불완전. 하이브리드 그룹을 켤 수 없습니다 |
| 살아 있는 `security.provider.<n>` 줄이 없거나 클래스 이름이 자리표시자다 | 해당 없음 | 불완전(provider 주입) |
| 빈 값으로 끝나는 자리가 있다(같은 자리는 마지막 값을 봅니다) | 해당 없음 | 불완전(provider 주입). JDK는 빈 자리에서 목록 읽기를 멈추므로 그 자리부터는 아무것도 등록되지 않습니다. 가장 낮은 번호를 적습니다 |
| 살아 있는 `security.provider.<n>` 줄이 있다 | 해당 없음 | JDK가 읽는 자리를 알리는 안내. 종료 상태는 바뀌지 않습니다 |

**JCA의 그룹은 `java.security`로 정해지지 않습니다**(v0.30.0부터 이렇게 판정합니다). JDK의 TLS도 Bouncy Castle의 TLS(BCJSSE)도 `jdk.tls.namedGroups`를 시스템 속성에서만 읽습니다. 그래서 도구가 만드는 조각에 이 줄을 더는 적지 않고, 계획이 직접 적은 조각에 이 줄이 있어도 판정이 달라지지 않습니다.

- **config-only는 종료 상태 3입니다.** 도구가 만드는 조각에는 주석만 있습니다. 노드의 TLS가 이미 하이브리드 그룹을 기본으로 제안하면 이 액션을 빼세요. 그렇지 않으면 JDK 업그레이드나 프록시를 계획하세요. 그룹을 켜려고 이 속성을 JVM 옵션으로 넣지는 마세요. 그 그룹이 없는 JDK는 제안하는 그룹이 줄거나 TLS를 시작하지 못합니다. JVM 옵션을 바꿀 권한이 있는지는 종료 상태에 반영하지 않으며, 도구는 옵션 파일을 만들지 않습니다.
- **provider 주입의 종료 상태 0은 계획에서 확인할 수 있는 등록 요건을 충족했다는 뜻입니다.** 등록 줄이 있고, 클래스 이름이 적혀 있고, 빈 자리가 없고, 목표가 불분명하지 않다는 것까지입니다. 노드에 provider가 등록되었다거나 TLS가 달라진다는 뜻이 아니며, stderr의 안내가 이 점을 알립니다. JDK의 TLS가 제안하는 그룹은 그대로입니다. BCJSSE처럼 그 자리를 대신하는 TLS provider만 자기 그룹을 제안합니다. 하이브리드 그룹을 제안하는 것과 실제로 협상되는 것도 다르므로 연결을 확인하세요.
- **BCJSSE에는 Bouncy Castle provider(BC)가 필요합니다.** 조각이 BCJSSE만 지정하고 BC를 지정하지 않으면, 대상 JVM에 BC가 이미 등록되어 있는지 확인하라고 안내합니다. 도구는 그것을 알 수 없으므로 종료 상태는 바꾸지 않습니다. 실측(Bouncy Castle 1.85, Temurin 8–25)에서 BC가 없으면 기본 TLS가 JDK의 것(SunJSSE)으로 남았고, 앱에는 오류가 보이지 않았습니다. 조각이 FIPS provider(BCFIPS)도 지정하면 이 안내를 내지 않습니다. `fips:BCFIPS`를 포함해 그 조합은 재지 않았으므로, 안내가 없다는 것만으로 동작한다고 볼 수 없습니다.
- **JAR 없이 2번 자리를 대체하는 경우.** JVM이 2번에 등록된 클래스를 찾지 못하면 그 자리는 채워지지 않습니다. 실측한 Temurin 17 이상(17.0.19, 21.0.13, 24.0.2, 25.0.5)의 기본 provider 목록에서는 RSA 키를 생성할 provider가 남지 않았습니다. 조각이 적용되기 전에 JAR을 클래스 경로에 넣으세요.

OpenSSL 목록에서 `-이름`은 앞에서 적은 그룹을 빼고, `DEFAULT`는 X25519MLKEM768을 적은 것으로 봅니다. 차례대로 적용하므로 `DEFAULT:-X25519MLKEM768`은 불완전입니다. 쉼표로 나눈 목록도 불완전입니다. OpenSSL이 그 줄을 통째로 무시하기 때문입니다.

도구는 줄을 읽을 뿐 파일이 어떻게 로드되는지는 보지 않습니다. `openssl.cnf`의 섹션이 서로 이어지는지, `.include`가 무엇을 가져오는지는 확인하지 않습니다.

`--rollback`도 같은 점검을 거칩니다. 파일을 지우는 일은 목표 알고리즘과 관계없으므로 그 경고는 하지 않지만, `deactivate`와 `restart`가 없어 활성화를 되돌릴 수 없는 것과 무엇을 되돌리는지 짚어 볼 근거가 없는 것은 정방향과 똑같이 따집니다.

**`--level l3`에서 비어 있는 훅은 지어내지 않습니다.** 계획에 `activate`가 없으면 그 작업을 만들지 않고 **일어나지 않는 일을 stderr로 알립니다**(예를 들어 재시작 훅이 없으면 「새 provider가 로드되지 않을 수 있음」). 활성화하는 방법은 앱이 시작되는 방식에 달려 있고, 도구는 그것을 알 수 없습니다.

**`--dsn`은 `PQCOTA_ORG`가 가리키는 조직으로 이력을 읽고 레코드를 씁니다**(설정하지 않으면 기본 조직이고, `PQCOTA_REQUIRE_ORG=1`이면 조직을 반드시 대야 합니다). `pqcota-records`도 같은 변수로 읽습니다.

**내용으로 가리키는 스냅샷 참조는 지문 형식을 밝힙니다**(v0.29.0부터 두 가지). `pqcota-snapshot-content/v2`는 이력이 v0.29.0부터 저장하는 v2 지문으로 찾습니다. 그 전에 저장된 스냅샷에는 v2 값이 없어 이 형식으로는 찾지 못합니다. `pqcota-snapshot-content/v1`은 모든 스냅샷에 있는 v1 지문으로 찾습니다. v1은 v2가 덮는 것을 다 덮지 않으므로(JCA 판 칸 등) v1 값 하나가 내용이 다른 스냅샷 둘에 맞을 수 있습니다. 그러면 그 참조는 **풀지 않습니다**. stderr에 그 스냅샷들을 적고 종료 상태는 3입니다. 가장 최근 것으로 풀지 않는 까닭은 그것이 다른 상태일 수 있기 때문입니다. v2나 스냅샷 id로 가리키세요. 내용이 같은 스냅샷 여럿(업그레이드 뒤 첫 적재가 더한 것 등)은 모호하지 않으며 가장 최근 것을 씁니다.

**`--dsn`이 하는 일은 기록이지 적용이 아닙니다.** 액션 *전*의 상태(모듈과 그 버전, provider 체인. 설정 자체는 기록하지 않습니다)를 기록하며, 나중에 되돌릴 때 무엇으로 돌아갈지 말하는 근거가 됩니다.

**JCA 배포본의 provider 체인은 배포본 전체를 대표할 때만 기록합니다.** 액션의 발견 항목이 JVM 여럿의 배포본이고(v0.12.0), 그 JVM들의 체인이 서로 다르거나, 일부 JVM의 체인을 보지 못했거나, 결과가 `pqcota-jvmscan --pid`로 만든 것이면 before에 provider 체인을 남기지 않습니다. 생성은 계속합니다. 기록의 note에 까닭이 남고(`before not captured: …`) 요약 줄의 `before not captured`에 셉니다. JVM을 모두 같은 체인으로 관측한 배포본은 전처럼 기록합니다.

**소스 근거.** 액션은 `pqcota-cbom-ingest --source-evidence`가 저장한 소스 근거를 가리킬 수 있습니다(`sourceEvidence`: 변환 결과, 항목,
선택적인 위치 하나, CBOM의 해시). 참조는 승인을 확인한 뒤, 무엇이든 출력하기 전에 같은 조직의 소스 근거 저장소에서 읽기 전용으로 찾습니다.

- **소스 근거만 있는 액션**(`findingId`도 `evidenceSources`도 없음)은 `APP_RECONFIG`와 `REBUILD`에서만 받습니다. 다른 종류는 런타임을
  바꾸므로 런타임 근거가 있어야 하고, 없으면 계획을 거부합니다. 이런 액션의 참조는 모두 찾아져야 합니다. 하나라도 찾지 못하거나 찾을
  `--dsn`이 없으면 **플레이북을 내기 전에** 계획 전체를 거부합니다(종료 1). stdout은 비고 기록도 남지 않습니다. 이런 액션의 기록에는
  before를 「캡처하지 못함」이 아니라 「해당 없음」으로 적습니다.
- **런타임 근거도 있는 액션**은 평소대로 생성합니다. 찾지 못한 소스 근거 참조가 있으면 그 참조에 기대는 소스 위치는 빼고, 사유를 플레이북
  주석과 기록에 남기며, 불완전으로 셉니다(종료 3).
- 찾은 참조는 플레이북에 주석으로 적습니다. 검토할 보고 위치입니다. CBOM에서 온 글이라 제어 문자를 이스케이프하고, 지금 소스와
  대조하지는 않습니다.

**가이드.** 액션은 작성자가 고른 가이드를 가리킬 수 있습니다(`guide`: id, 판, 가이드 매니페스트와 본문의 sha256, 작성자가 확인한 용도와
적용 조건, 그 액션의 어느 근거로 골랐는지). `--guide-dir`는 가이드 판마다 디렉터리가 하나씩 있는 로컬 카탈로그입니다
([pqcota의 카탈로그](https://github.com/randyinthedev-hash/pqcota/blob/main/docs/guides/catalog/README.md)). 매니페스트, 본문, 예제마다
계획과 해시로 대조합니다. URL에서 받지 않고, 다른 판으로 바꾸지 않습니다. 가이드를 고른 근거는 무엇이든 출력하기 전에 찾습니다(런타임
근거는 `--dsn`이 필요합니다).

- 소스 근거만 있는 액션의 가이드가 맞지 않으면 플레이북을 내기 전에 계획 전체를 거부합니다.
- 그 밖의 액션은 가이드만 빼고, 사유(기대 해시와 실제 해시 포함)를 stderr와 기록에 남기며, 불완전으로 셉니다(종료 3). config 조각은
  그대로 만듭니다.
- **플레이북에 `approved guide`라고 쓰는 것은 이번 실행이 승인 서명을 검증했을 때뿐입니다.** `--allow-unverified-approvals`로 돌면 같은
  가이드를 「guide named in the plan (approval signatures NOT verified …)」로 적습니다.

### 적용하기

```bash
pqcota-provision --level l2 plan.json > provision.yml
ansible-playbook -i targets.ini -e pqcota_module_sha256_oqsprovider=<sha256> provision.yml
```

관측에서 쓴 것과 같은 `targets.ini`를 쓰세요([`pqcota-hosts`](https://github.com/randyinthedev-hash/pqcota-discovery/blob/main/cmd/README.ko.md#pqcota-hosts)).

**도구는 provider 모듈을 제공하지 않습니다.** 플레이북은 컨트롤러의 `files/<module file>`을 대상에 복사하므로, 사용자가 그 파일을 거기에 두어야 합니다.

| 변수 | 하는 일 |
|---|---|
| `pqcota_module_src_<provider>` | 그 모듈의 컨트롤러 로컬 경로입니다. 없으면 `pqcota_module_src`, 그것도 없으면 `files/<module file>`입니다 |
| `pqcota_module_sha256_<provider>` | **무결성 게이트**: 배치한 뒤 대상에서 sha256을 측정해 다르면 멈춥니다. 없으면 `pqcota_module_sha256`, 둘 다 없으면 점검을 건너뜁니다 |

`<provider>`는 계획의 `providerChoice`에서 **영숫자 외의 모든 문자를 `_`로 바꾼 것**입니다(`acme-pqc` → `acme_pqc`). Ansible의 변수 이름 규칙이기 때문입니다. 하이픈을 그대로 두고 주면 **변수가 인식되지 않고 점검은 아무 오류 없이 건너뜁니다.**

해시는 **복사한 뒤 대상에서** 측정합니다. 컨트롤러의 원본이 아니라 노드에 실제로 놓인 파일을 측정하므로 전송 중 손상과 경로 실수도 잡힙니다. 어긋나면 그 노드에서 멈춥니다.

sha256을 주기를 권합니다. 이것은 대상에서 암호 연산을 수행할 네이티브 코드를 심는 일이므로 **심은 것을 고정할 방법**이 필요합니다. 주지 않아도 오류는 아닙니다. **점검 작업 전체를 건너뜁니다.**

### 되돌리기

```bash
pqcota-provision --level l2 --rollback plan.json > provision-rollback.yml
ansible-playbook -i targets.ini provision-rollback.yml
```

적용은 원본을 덮어쓰지 않고 파일을 더합니다. 되돌림은 이 계획이 놓은 파일만 지우고, L3에서는 `deactivate` 훅이 활성화도 되돌립니다. 같은 경로의 이전 pqcota 판을 되살리지는 않습니다.

## ② 승인: 계획에 서명 붙이기

### `pqcota-approve`

```
pqcota-approve --approver <id> [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
pqcota-approve --review [--dsn <postgres>] [--guide-dir <dir>] <plan.json>
```

| 인자 · 옵션 | 하는 일 |
|---|---|
| `--approver <id>` | 승인자 id입니다. **`:`는 쓸 수 없습니다.** 서명 문자열의 구분자입니다 |
| `--dsn <postgres>` | 소스 근거 저장소와 이력이며 읽기 전용으로 엽니다. **소스 근거만 있는 액션이 있거나, 가이드가 어떤 근거로 골라졌으면 필요합니다.** 서명하기 전에 그 참조를 찾고, 하나라도 찾지 못하면 서명하지 않습니다. 그 밖에는 주지 않아도 됩니다 |
| `--guide-dir <dir>` | 로컬 가이드 카탈로그입니다. **계획에 가이드가 있으면 필요합니다.** 서명하기 전에 가이드마다 해시로 대조하고, 하나라도 맞지 않으면 서명하지 않습니다 |
| `--review` | 서명하지 않습니다. 승인할 것을 보여 줍니다. 액션마다 근거, 제목과 검증한 해시가 붙은 가이드, 작성자가 확인한 용도와 적용 조건, 가이드를 고른 근거, 관측 한계를 보이고, 그 뒤에 **검증한 가이드 본문 전문**을 붙입니다. 종료 0이면 서명할 수 있는 계획입니다. 서명할 때도 같은 요약(본문 전문 제외)을 stderr에 냅니다 |
| `env PQCOTA_APPROVAL_KEY` | base64 ed25519 **개인 키**이며, [`pqcota-keygen`](https://github.com/randyinthedev-hash/pqcota-common/blob/main/cmd/README.ko.md#pqcota-keygen)이 만든 것입니다 |

서명된 계획은 stdout으로 나옵니다. 서명 문자열의 형식은 `<approver>:ed25519:<base64>`이며, **승인 서명 자체를 뺀 계획 전체**를 덮습니다.

**첫 승인이 계획을 확정합니다.** 판정이 끝난 계획은 `status=IN_REVIEW`에 승인 필드와 확정 시각이 빈 채로 도착합니다. 이 명령은 상태를 `FINALIZED`로 올리고 `finalized_at`을 찍은 뒤 **그 다음에** 서명합니다. 서명이 둘 다 덮으므로, 순서를 바꾸면 방금 한 서명이 깨집니다. 두 번째 승인부터는 아무것도 바꾸지 않고 서명만 더합니다.

| 도착하는 상태 | 하는 일 |
|---|---|
| `IN_REVIEW` | 승인과 확정 시각이 **없어야 합니다.** 있으면 손상으로 보고 거부합니다. 액션이 있어야 하고, 액션마다 대상 노드와 종류가 있어야 합니다. 통과하면 `FINALIZED`로 올리고 시각을 찍고 서명합니다 |
| `FINALIZED` | 승인과 확정 시각이 **모두 있어야 합니다.** 하나라도 없으면 손상으로 보고 거부합니다. 액션 구조는 `IN_REVIEW`와 똑같이 점검합니다. 온전하면 서명만 더합니다 |
| `DRAFT` · `UNSPECIFIED` | 거부합니다 |

거부하면 stdout으로는 아무것도 나가지 않습니다. 종료 상태는 `1`(거부) 또는 `2`(사용법)입니다.

**승인자 id는 서명 안에 들어갑니다.** 검증할 때 그 사람의 키로만 확인하기 위해서입니다. 키를 목록으로 받으면 아무 키로나 통과한 서명이 아무 이름으로나 도착할 수 있고, 서명은 「누군가 승인했다」까지만 답하게 됩니다.

**서명한 뒤에 계획을 고치면 승인은 무효가 됩니다.** 그것이 요점입니다. 승인자는 계획의 이름이 아니라 액션의 내용에 책임을 집니다.

```bash
pqcota-keygen                                     # the approver's key pair
PQCOTA_APPROVAL_KEY=<priv> pqcota-approve --approver reviewer-1 plan.json > plan.signed.json
PQCOTA_APPROVAL_KEYS=reviewer-1=<pub> pqcota-provision --level l2 plan.signed.json > provision.yml
```

## ③ 조회: 되돌림 근거 읽기

### `pqcota-records`

```
pqcota-records [node]
pqcota-records -init-schema
```

| 인자 | 하는 일 |
|---|---|
| `[node]` | 그 노드만 봅니다. 생략하면 전부입니다 |
| `-init-schema` | 프로비저닝 기록 테이블을 한 트랜잭션으로 만들고 끝납니다. 노드 인자를 받지 않습니다. 처음 `pqcota-provision --dsn`을 실행하기 전과 판을 올릴 때마다 스키마 소유자로 실행합니다([데이터베이스 준비](https://github.com/randyinthedev-hash/pqcota-inventory/blob/main/cmd/README.ko.md#데이터베이스-준비)) |

`env PQCOTA_DSN`이 필요합니다. `pqcota-provision --dsn`이 쓴 저장소를 읽습니다. id, 상태, 영향받는 앱, 변경 전에 캡처한 모듈, 스냅샷 참조를 나열합니다. **읽기 전용이며 상태를 바꾸지 않습니다.** 테이블도 만들지 않습니다. 테이블이 없으면 `-init-schema`를 안내하고 종료 상태 1로 멈추며, 읽기 권한만 있는 계정으로도 실행됩니다.

## ④ 입력의 출처: 확정된 계획

**이 리포지터리는 계획을 만들지 않습니다. 읽기만 합니다.** `FinalizedPlan`은 공개 계약(`plan.proto`)이므로 JSON으로 직접 씁니다. 액션 종류와 런타임별 샘플과 필드 설명은 [`examples/provisioning/plans/`](../examples/provisioning/plans/README.ko.md)에 있습니다. 가장 가까운 것을 골라 `targetNodeId`, 경로, provider를 자신의 것으로 바꾸세요.

**`status`는 `PLAN_STATUS_FINALIZED`여야 하며**, 아니면 거부합니다. 확정되지 않은 계획의 배포를 막는 게이트입니다.

`--dsn`을 주었을 때 읽는 변경 전 발견 항목과 `app_keys`는 인벤토리에 쌓인 이력에서 옵니다(`pqcota-inventory`가 읽는 것과 같은 저장소). → [pqcota-inventory cmd 명령 지도](https://github.com/randyinthedev-hash/pqcota-inventory/blob/main/cmd/README.ko.md)

---

**무엇을 언제 쓰나**
- 계획을 받아 적용할 산출물을 만든다 → **①**. `--level`이 어디까지 갈지 정합니다.
- 액션 뒤에 되돌린다 → **①**, 같은 계획에 `--rollback`을 붙입니다.
- 계획에 승인 서명을 붙인다 → **②**. 계획이 완전히 고정된 **뒤에** 합니다.
- 무엇이 스테이징되었는지, 변경 전은 무엇이었는지 → **③**.

> 로직은 `pkg/provisioning/`에 있고(계획 게이트, 분류 체계 → 설정 생성기, `GenerateProvisioningPlaybook`, `CaptureState`, `RecordStore` Mem/Pg), 이 명령들은 그것을 조립하는 얇은 진입점입니다.
