# D단계 — 공개 대시보드 배포 절차

공개 대시보드 설계를 구현한 코드다.
**검증하지 못한 것**: 실제 Azure에서의 권한 반영, Application Insights 조회 권한, Flex 최대 인스턴스 하한. 아래 "막히면"을 본다.

선행: 가드가 2단계 이상 끝나 있다 (`rg-guard`, Service Bus, 가드 Function App과 Application Insights가 있다). VM이 있다.
모든 명령은 프로젝트 루트(`~/project/cloud-summunjang`)에서 시작한다.

## D-1. 로컬 테스트 (5분)

```bash
source .venv/bin/activate
uv pip install -r dashboard_app/requirements.txt pytest
cd dashboard_app && python -m pytest -q tests && cd ..      # 13 passed
```

## D-2. 리소스 만들기 (15분)

```bash
source .venv/bin/activate && source env.sh
az group create -n $RG_DASH -l $LOC -o table
az storage account create -n $ST_DASH -g $RG_DASH -l $LOC --sku Standard_LRS --kind StorageV2 \
  --allow-blob-public-access false --https-only true --min-tls-version TLS1_2 -o table
az functionapp create -g $RG_DASH -n $DASH_APP --storage-account $ST_DASH \
  --flexconsumption-location $LOC --runtime python --runtime-version 3.12 -o table
az functionapp identity assign -g $RG_DASH -n $DASH_APP --query principalId -o tsv
source env.sh && echo ${DASH_MI:+DASH_MI 있음}
```

## D-3. 읽기 권한 4개 ⚠️ (10분)

실행 전에 운영자에게 설명: 대시보드 관리 ID에 **읽기 역할만**, **리소스 하나씩** 준다. 쓰기 역할은 없다.
되돌리기: 운영자가 `az role assignment delete`로 지운다(자동화 도구는 삭제하지 않음).

```bash
source .venv/bin/activate && source env.sh
AI_ID=$(az resource show -g $RG_GUARD -n $FUNC_APP --resource-type Microsoft.Insights/components --query id -o tsv)
VM_ID=$(az vm show -g $RG_TARGET -n $VM_NAME --query id -o tsv)
az role assignment create --assignee-object-id $DASH_MI --assignee-principal-type ServicePrincipal \
  --role "Storage Table Data Reader" --scope $ST_GUARD_ID/tableServices/default/tables/history -o none
az role assignment create --assignee-object-id $DASH_MI --assignee-principal-type ServicePrincipal \
  --role "Monitoring Reader" --scope $SB_ID -o none
az role assignment create --assignee-object-id $DASH_MI --assignee-principal-type ServicePrincipal \
  --role "Monitoring Reader" --scope $AI_ID -o none
az role assignment create --assignee-object-id $DASH_MI --assignee-principal-type ServicePrincipal \
  --role "Monitoring Reader" --scope $VM_ID -o none
az role assignment list --assignee $DASH_MI --all --query "[].roleDefinitionName" -o tsv   # 4줄
```

## D-4. 앱 설정과 비용 상한 (10분)

리소스 ID는 앱 설정에만 둔다(화면에는 나가지 않는다). 비밀값은 없다.

```bash
source .venv/bin/activate && source env.sh
AI_ID=$(az resource show -g $RG_GUARD -n $FUNC_APP --resource-type Microsoft.Insights/components --query id -o tsv)
VM_ID=$(az vm show -g $RG_TARGET -n $VM_NAME --query id -o tsv)
az functionapp config appsettings set -g $RG_DASH -n $DASH_APP -o none --settings \
  GUARD_TABLE_ENDPOINT=https://$ST_GUARD.table.core.windows.net \
  SB_ID=$SB_ID AI_ID=$AI_ID VM_ID=$VM_ID WINDOW_MINUTES=60 HISTORY_DAYS=3
az functionapp config appsettings list -g $RG_DASH -n $DASH_APP --query "[].name" -o tsv
az functionapp scale config set -g $RG_DASH -n $DASH_APP --maximum-instance-count 1 -o none
az functionapp scale config show -g $RG_DASH -n $DASH_APP -o table
```
`--maximum-instance-count 1`이 거부되면 오류에 나온 허용 최솟값으로 다시 설정하고 dev-log에 적는다.

## D-5. 배포와 확인 (15분)

```bash
source .venv/bin/activate && source env.sh
cd dashboard_app && func azure functionapp publish $DASH_APP && cd ..
HOST=$(az functionapp show -g $RG_DASH -n $DASH_APP --query defaultHostName -o tsv)
echo "https://$HOST/dashboard"
curl -s -o /dev/null -w "%{http_code}\n" "https://$HOST/dashboard"     # 200
```
Flex 앱의 주소는 `func-dash-<SFX>.azurewebsites.net`이 아니라 지역이 붙은 긴 이름일 수 있다. 반드시 위 `defaultHostName`으로 확인한다.

**완료 기준**
1. 휴대폰 데이터망(와이파이 끔)에서 주소를 열면 화면이 뜬다.
2. 화면에 구독 ID·IP·전체 리소스 ID가 없다 (운영자가 눈으로 확인).
3. 공개 Blob을 한 번 재현하면 몇 분 안에 이력 표에 "닫음"이 생긴다.
4. 세 구역 중 "불러오지 못함"이 있으면 아래 표.

**증빙**: 휴대폰 화면 `D_대시보드_모바일.png`, 노트북 화면 `D_대시보드.png`.

## 막히면

| 증상 | 원인·조치 |
| --- | --- |
| 모든 구역이 "권한 없음(403)" | 역할 반영 전. 5~10분 기다린 뒤 새로 고침 (캐시 60초) |
| 이력만 "권한 없음" | D-3 첫 역할의 범위가 `$ST_GUARD_ID/tableServices/default/tables/history`(테이블 하나)인지 확인. 테이블 범위 할당은 반영이 계정 범위보다 늦을 수 있어 10분까지 기다린다 |
| 함수 구역만 "권한 없음" | Application Insights가 Log Analytics 작업 영역 기반이면 작업 영역 쪽 읽기 권한이 더 필요할 수 있다. `az monitor app-insights component show -g $RG_GUARD -a $FUNC_APP --query workspaceResourceId -o tsv`로 작업 영역 ID를 얻어 그 범위로 `Monitoring Reader`를 하나 더 준다(운영자에게 설명 후) |
| 함수 구역이 비어 있다(전부 0) | 최근 60분에 이벤트 처리가 없었던 것이다. 정상. 부하 실험 결과를 보이려면 `WINDOW_MINUTES`를 늘린다(최대 1440) |
| 404 | 주소 끝이 `/dashboard`인지 확인. 배포 출력에 `dashboard` 함수가 있는지 확인 |
| 500 | 포털 → 대시보드 앱 → Application Insights 로그에서 `exceptions` 확인 |
| 앱 설정 누락 | D-4의 이름 목록에 `GUARD_TABLE_ENDPOINT`, `SB_ID`, `AI_ID`, `VM_ID`가 다 있는지 |

## 교수님 제출

- 제출하는 것: `https://<defaultHostName>/dashboard`
- 검사 기간 동안 켜 두어야 하는 것: 가드 Function App, 대시보드 Function App, Service Bus, 스토리지. VM은 중지 상태여도 화면은 정상이다.
- 10-4 정리(삭제)는 검사가 끝난 뒤 운영자가 한다.
