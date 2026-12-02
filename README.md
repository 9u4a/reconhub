# ReconHub

[![test](https://github.com/9u4a/reconhub/actions/workflows/test.yml/badge.svg)](https://github.com/9u4a/reconhub/actions/workflows/test.yml)
[![license](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Burp Suite에 쌓인 트래픽을 진단하기 좋게 정리해 주는 확장입니다.

## 개요

Proxy History와 Site Map을 읽어 **엔드포인트·파라미터·민감정보·설정 오류·JS 분석 결과**를 한곳에 모으고,
리포트(JSON·HTML·Markdown·SARIF)로 내보냅니다.

- **패시브 기본**: 이미 캡처된 트래픽만 분석하고, 대상 서버에 요청을 보내지 않습니다.
- **ACTIVE는 Match & Replace 하나**: 기본 꺼짐, 실행 전마다 미리보기와 확인을 거칩니다.
- 리포트에 들어가는 시크릿은 마스킹합니다.

> 허가받은 진단 범위 안에서만 사용하세요.

![Parameters 탭](https://github.com/9u4a/reconhub/releases/download/reconhub-v0.57.0/reconhub-parameters.png)
<sub>호스트 정보는 모자이크 처리</sub>

## 기능

| 탭 | 내용 |
|---|---|
| **Dashboard** | 전체 요약과 호스트별 현황 |
| **Endpoints** | 요청 경로 목록, 경로 템플릿(`/users/{id}`), 인증 여부 |
| **Parameters** | 파라미터 목록과 IDOR·SSRF 등 취약점 후보 분류 |
| **Findings** | 민감정보·설정 오류·노출 파일·응답 시그니처 탐지 결과, 항목마다 테스트 방법 힌트 |
| **JS Assets / JS Analysis** | JS 파일과 HTML 인라인 스크립트의 시크릿·DOM XSS·숨은 경로와 파라미터 |
| **Client Flows** | JS에서 찾은 API 호출(fetch·axios·Angular 등), Repeater로 보내기 |
| **Tech** | 호스트별 기술 스택과 빠진 보안 헤더 |
| **Match & Replace** ⚠ACTIVE | 선택한 요청을 여러 세션으로 재전송해 권한 우회 비교 |
| **Snapshot Diff** | 저장해 둔 상태와 지금을 비교 |

탐지 항목 전체 목록은 [docs/FEATURES.md](docs/FEATURES.md)에 있습니다.

## 사용법

**설치**
1. [Releases](https://github.com/9u4a/reconhub/releases/latest)에서 `reconhub-<version>-all.jar`를 받습니다.
2. Burp **Extensions → Installed → Add** → Extension type **Java** → 받은 JAR 선택.
3. 상단에 **ReconHub** 탭이 생기면 끝입니다.

요구 사항: Burp Suite Community/Professional 2023.12 이상(Java 17+).

**진단 흐름**
1. Burp **Target → Scope**에 대상을 넣습니다.
2. ReconHub **Settings** 상단의 **Ingest Site Map**을 누릅니다(또는 **Live capture**를 켭니다).
3. 각 탭에서 결과를 보고, Findings는 우클릭으로 분류합니다.
4. **Settings → Export & Data**에서 리포트를 내보냅니다.

특정 요청만 넣으려면 다른 Burp 탭에서 우클릭 → **Send to ReconHub**.

## 변경 이력

버전별 변경사항은 [GitHub Releases](https://github.com/9u4a/reconhub/releases)에 있습니다.
